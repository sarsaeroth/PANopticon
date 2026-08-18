#!/usr/bin/env python3
"""Static triage of PE images.

Emits a machine-readable structural summary: sections with entropy, imports,
exports, signing, debug/PDB info, overlay, and protector heuristics. Designed as
the first pass over a corpus binary — cheap, no disassembly, no Ghidra — to
answer "which parts of this image are analyzable statically" before committing
to an expensive import.

Usage:
    pe_triage.py IMAGE [IMAGE ...] [--json DIR] [--full]
"""

import argparse
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path

import pefile

# Sections a packer/protector commonly leaves behind. Presence is suggestive,
# absence proves nothing — VMProtect can be told to rename them.
PROTECTOR_SECTIONS = {
    ".vmp": "VMProtect",
    ".themida": "Themida",
    ".winlice": "Themida/WinLicense",
    ".enigma": "Enigma",
    ".upx": "UPX",
    ".aspack": "ASPack",
    ".arxan": "Arxan",
}

# Above this, a section's contents are effectively incompressible — packed,
# encrypted, or virtualized bytecode rather than ordinary code.
HIGH_ENTROPY = 7.0


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return abs(-sum((c / n) * math.log2(c / n) for c in counts.values()))


def section_flags(section) -> str:
    c = section.Characteristics
    return "".join(
        [
            "r" if c & 0x40000000 else "-",
            "w" if c & 0x80000000 else "-",
            "x" if c & 0x20000000 else "-",
        ]
    )


def describe_sections(pe) -> list:
    out = []
    for s in pe.sections:
        raw = s.get_data()
        name = s.Name.rstrip(b"\x00").decode("utf-8", "replace") or "<unnamed>"
        out.append(
            {
                "name": name,
                "vaddr": s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "raw_offset": s.PointerToRawData,
                "raw_size": s.SizeOfRawData,
                "flags": section_flags(s),
                "entropy": round(shannon_entropy(raw), 3),
            }
        )
    return out


def describe_imports(pe) -> dict:
    """Import table as {dll: [symbol, ...]}.

    A driver's import list *is* its capability surface — which is exactly what
    Track A boundary mapping wants, and it survives virtualization of the body.
    """
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return {}
    out = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("utf-8", "replace") if entry.dll else "<none>"
        syms = []
        for imp in entry.imports:
            if imp.name:
                syms.append(imp.name.decode("utf-8", "replace"))
            elif imp.ordinal is not None:
                syms.append(f"#{imp.ordinal}")
        out.setdefault(dll, []).extend(sorted(syms))
    return out


def describe_exports(pe) -> list:
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return []
    out = []
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        out.append(
            {
                "name": exp.name.decode("utf-8", "replace") if exp.name else None,
                "ordinal": exp.ordinal,
                "rva": exp.address,
            }
        )
    return out


def describe_debug(pe) -> list:
    """Debug directory entries, and the PDB path if a CodeView record is present.

    A retained PDB path names the build and tells us whether symbols are even
    theoretically fetchable.
    """
    out = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        item = {"type": pefile.DEBUG_TYPE.get(entry.struct.Type, entry.struct.Type)}
        data = entry.entry
        if data is not None and hasattr(data, "PdbFileName"):
            item["pdb"] = data.PdbFileName.rstrip(b"\x00").decode("utf-8", "replace")
            if hasattr(data, "Signature_Data"):
                item["guid"] = str(data.Signature_Data)
            item["age"] = getattr(data, "Age", None)
        out.append(item)
    return out


def security_directory(pe) -> dict:
    """Authenticode certificate table: offset and size only, not the blob."""
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
    except (AttributeError, IndexError, KeyError):
        return {"present": False}
    return {"present": bool(d.VirtualAddress and d.Size), "offset": d.VirtualAddress, "size": d.Size}


def overlay_info(pe, path: Path) -> dict:
    """Bytes past the end of the last section.

    For a signed driver most of the overlay is the certificate; anything much
    larger than the security directory is appended data worth a look.
    """
    end = max((s.PointerToRawData + s.SizeOfRawData) for s in pe.sections) if pe.sections else 0
    total = path.stat().st_size
    return {"offset": end, "size": max(0, total - end)}


def protector_guess(sections: list, imports: dict) -> dict:
    """Heuristics only. Reports evidence, not a verdict."""
    hits = []
    for s in sections:
        low = s["name"].lower()
        for marker, product in PROTECTOR_SECTIONS.items():
            if low.startswith(marker):
                hits.append({"section": s["name"], "suggests": product})

    high = [s for s in sections if s["entropy"] >= HIGH_ENTROPY]
    exec_sections = [s for s in sections if "x" in s["flags"]]
    import_count = sum(len(v) for v in imports.values())

    return {
        "named_sections": hits,
        "high_entropy_sections": [
            {"name": s["name"], "entropy": s["entropy"], "vsize": s["vsize"]} for s in high
        ],
        "executable_sections": len(exec_sections),
        "import_count": import_count,
        # A large image with a small import table means imports are resolved at
        # runtime — the classic protected-driver shape.
        "sparse_imports": import_count < 50,
    }


def triage(path: Path, full: bool = False) -> dict:
    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ]
    )

    sections = describe_sections(pe)
    imports = describe_imports(pe)

    digest = hashlib.sha256(path.read_bytes()).hexdigest()

    result = {
        "path": str(path),
        "name": path.name,
        "size": path.stat().st_size,
        "sha256": digest,
        "machine": pefile.MACHINE_TYPE.get(
            pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)
        ),
        "subsystem": pefile.SUBSYSTEM_TYPE.get(
            pe.OPTIONAL_HEADER.Subsystem, pe.OPTIONAL_HEADER.Subsystem
        ),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "entrypoint": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
        "sections": sections,
        "imports": imports,
        "exports": describe_exports(pe),
        "debug": describe_debug(pe),
        "signature": security_directory(pe),
        "overlay": overlay_info(pe, path),
        "protector": protector_guess(sections, imports),
    }
    pe.close()

    if not full:
        # Keep the payload proportionate: symbol names per DLL, not every one.
        result["imports"] = {k: v for k, v in imports.items()}
    return result


def human_summary(r: dict, cap: int = 64) -> str:
    lines = []
    mb = r["size"] / (1024 * 1024)
    lines.append(f"{r['name']}  ({mb:.1f} MB, {r['machine']}, {r['subsystem']})")
    lines.append(f"  sha256   {r['sha256'][:32]}…")
    lines.append(f"  image    base=0x{r['image_base']:x} ep=0x{r['entrypoint']:x} "
                 f"size_of_image={r['size_of_image']:,}")

    lines.append(f"  sections ({len(r['sections'])}):")
    for s in r["sections"][:cap]:
        lines.append(
            f"    {s['name']:<10} {s['flags']}  vaddr=0x{s['vaddr']:<9x} "
            f"vsize={s['vsize']:>11,}  raw={s['raw_size']:>11,}  H={s['entropy']:.2f}"
        )
    if len(r["sections"]) > cap:
        lines.append(f"    … {len(r['sections']) - cap} more")

    imp = r["imports"]
    total_syms = sum(len(v) for v in imp.values())
    lines.append(f"  imports  {len(imp)} DLL(s), {total_syms} symbol(s)")
    for dll, syms in list(imp.items())[:cap]:
        lines.append(f"    {dll:<24} {len(syms):>4}")

    if r["exports"]:
        lines.append(f"  exports  {len(r['exports'])}")

    for d in r["debug"]:
        if "pdb" in d:
            lines.append(f"  pdb      {d['pdb']}")

    sig = r["signature"]
    lines.append(
        f"  signed   {'yes' if sig.get('present') else 'no'}"
        + (f" (cert table {sig['size']:,} bytes)" if sig.get("present") else "")
    )
    ov = r["overlay"]
    lines.append(f"  overlay  {ov['size']:,} bytes at 0x{ov['offset']:x}")

    p = r["protector"]
    if p["named_sections"]:
        marks = ", ".join(f"{h['section']}→{h['suggests']}" for h in p["named_sections"])
        lines.append(f"  protector {marks}")
    if p["high_entropy_sections"]:
        names = ", ".join(
            f"{h['name']}(H={h['entropy']})" for h in p["high_entropy_sections"][:6]
        )
        lines.append(f"  high-H   {names}")
    if p["sparse_imports"]:
        lines.append(f"  NOTE     sparse import table ({p['import_count']}) — "
                     f"runtime resolution likely")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("images", nargs="+", type=Path)
    ap.add_argument("--json", type=Path, metavar="DIR",
                    help="write full per-image JSON into DIR")
    ap.add_argument("--full", action="store_true",
                    help="retain every import symbol in the JSON")
    args = ap.parse_args()

    if args.json:
        args.json.mkdir(parents=True, exist_ok=True)

    rc = 0
    for path in args.images:
        try:
            r = triage(path, full=args.full)
        except Exception as exc:  # a corpus binary that won't parse is a finding
            print(f"{path.name}: PARSE FAILED — {exc}", file=sys.stderr)
            rc = 1
            continue
        print(human_summary(r))
        print()
        if args.json:
            out = args.json / f"{path.name}.json"
            out.write_text(json.dumps(r, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
