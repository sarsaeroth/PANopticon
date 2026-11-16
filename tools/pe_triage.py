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
            pe = pefile.PE(str(path), fast_load=True)
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                ]
            )

            # sections, with rwx flags and Shannon entropy
            sections = []
            for sec in pe.sections:
                raw = sec.get_data()
                name = sec.Name.rstrip(b"\x00").decode("utf-8", "replace")
                if not name:
                    name = "<unnamed>"
                c = sec.Characteristics
                flags = ""
                if c & 0x40000000:
                    flags += "r"
                else:
                    flags += "-"
                if c & 0x80000000:
                    flags += "w"
                else:
                    flags += "-"
                if c & 0x20000000:
                    flags += "x"
                else:
                    flags += "-"
                if not raw:
                    entropy = 0.0
                else:
                    counts = Counter(raw)
                    n = len(raw)
                    # keep sum(): it uses compensated float summation
                    terms = []
                    for count in counts.values():
                        terms.append((count / n) * math.log2(count / n))
                    entropy = abs(-sum(terms))
                sections.append(
                    {
                        "name": name,
                        "vaddr": sec.VirtualAddress,
                        "vsize": sec.Misc_VirtualSize,
                        "raw_offset": sec.PointerToRawData,
                        "raw_size": sec.SizeOfRawData,
                        "flags": flags,
                        "entropy": round(entropy, 3),
                    }
                )

            # imports as {dll: [symbol, ...]}: a driver's capability surface,
            # which survives virtualization of the body
            imports = {}
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    if entry.dll:
                        dll = entry.dll.decode("utf-8", "replace")
                    else:
                        dll = "<none>"
                    syms = []
                    for imp in entry.imports:
                        if imp.name:
                            syms.append(imp.name.decode("utf-8", "replace"))
                        elif imp.ordinal is not None:
                            syms.append(f"#{imp.ordinal}")
                    if dll not in imports:
                        imports[dll] = []
                    imports[dll].extend(sorted(syms))

            digest = hashlib.sha256(path.read_bytes()).hexdigest()

            # exports
            exports = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        exp_name = exp.name.decode("utf-8", "replace")
                    else:
                        exp_name = None
                    exports.append({"name": exp_name, "ordinal": exp.ordinal, "rva": exp.address})

            # debug directory; a retained PDB path names the build
            debug = []
            if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
                for entry in pe.DIRECTORY_ENTRY_DEBUG:
                    dtype = entry.struct.Type
                    if dtype in pefile.DEBUG_TYPE:
                        dtype = pefile.DEBUG_TYPE[dtype]
                    item = {"type": dtype}
                    data = entry.entry
                    if data is not None and hasattr(data, "PdbFileName"):
                        item["pdb"] = data.PdbFileName.rstrip(b"\x00").decode("utf-8", "replace")
                        if hasattr(data, "Signature_Data"):
                            item["guid"] = str(data.Signature_Data)
                        if hasattr(data, "Age"):
                            item["age"] = data.Age
                        else:
                            item["age"] = None
                    debug.append(item)

            # Authenticode certificate table: offset and size only
            try:
                d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
                ]
                signature = {"present": bool(d.VirtualAddress and d.Size),
                             "offset": d.VirtualAddress, "size": d.Size}
            except (AttributeError, IndexError, KeyError):
                signature = {"present": False}

            # overlay: bytes past the end of the last section
            end = 0
            if pe.sections:
                end = None
                for sec in pe.sections:
                    sec_end = sec.PointerToRawData + sec.SizeOfRawData
                    if end is None or sec_end > end:
                        end = sec_end
            total = path.stat().st_size
            overlay = {"offset": end, "size": max(0, total - end)}

            # protector heuristics: evidence, not a verdict
            hits = []
            for sec in sections:
                low = sec["name"].lower()
                for marker, product in PROTECTOR_SECTIONS.items():
                    if low.startswith(marker):
                        hits.append({"section": sec["name"], "suggests": product})
            high = []
            exec_count = 0
            for sec in sections:
                if sec["entropy"] >= HIGH_ENTROPY:
                    high.append({"name": sec["name"], "entropy": sec["entropy"], "vsize": sec["vsize"]})
                if "x" in sec["flags"]:
                    exec_count += 1
            import_count = 0
            for syms in imports.values():
                import_count += len(syms)
            protector = {
                "named_sections": hits,
                "high_entropy_sections": high,
                "executable_sections": exec_count,
                "import_count": import_count,
                # A large image with a small import table means imports are resolved at
                # runtime — the classic protected-driver shape.
                "sparse_imports": import_count < 50,
            }

            if pe.FILE_HEADER.Machine in pefile.MACHINE_TYPE:
                machine = pefile.MACHINE_TYPE[pe.FILE_HEADER.Machine]
            else:
                machine = hex(pe.FILE_HEADER.Machine)
            if pe.OPTIONAL_HEADER.Subsystem in pefile.SUBSYSTEM_TYPE:
                subsystem = pefile.SUBSYSTEM_TYPE[pe.OPTIONAL_HEADER.Subsystem]
            else:
                subsystem = pe.OPTIONAL_HEADER.Subsystem
            r = {
                "path": str(path),
                "name": path.name,
                "size": path.stat().st_size,
                "sha256": digest,
                "machine": machine,
                "subsystem": subsystem,
                "timestamp": pe.FILE_HEADER.TimeDateStamp,
                "image_base": pe.OPTIONAL_HEADER.ImageBase,
                "entrypoint": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
                "sections": sections,
                "imports": imports,
                "exports": exports,
                "debug": debug,
                "signature": signature,
                "overlay": overlay,
                "protector": protector,
            }
            pe.close()
            if not args.full:
                # Keep the payload proportionate: symbol names per DLL, not every one.
                imports_copy = {}
                for k, v in imports.items():
                    imports_copy[k] = v
                r["imports"] = imports_copy
        except Exception as exc:  # a corpus binary that won't parse is a finding
            print(f"{path.name}: PARSE FAILED — {exc}", file=sys.stderr)
            rc = 1
            continue

        # human summary (at most 64 sections / DLLs listed)
        cap = 64
        lines = []
        mb = r["size"] / (1024 * 1024)
        lines.append(f"{r['name']}  ({mb:.1f} MB, {r['machine']}, {r['subsystem']})")
        lines.append(f"  sha256   {r['sha256'][:32]}…")
        lines.append(f"  image    base=0x{r['image_base']:x} ep=0x{r['entrypoint']:x} "
                     f"size_of_image={r['size_of_image']:,}")
        lines.append(f"  sections ({len(r['sections'])}):")
        for sec in r["sections"][:cap]:
            lines.append(
                f"    {sec['name']:<10} {sec['flags']}  vaddr=0x{sec['vaddr']:<9x} "
                f"vsize={sec['vsize']:>11,}  raw={sec['raw_size']:>11,}  H={sec['entropy']:.2f}"
            )
        if len(r["sections"]) > cap:
            lines.append(f"    … {len(r['sections']) - cap} more")
        imp = r["imports"]
        total_syms = 0
        for syms in imp.values():
            total_syms += len(syms)
        lines.append(f"  imports  {len(imp)} DLL(s), {total_syms} symbol(s)")
        for dll, syms in list(imp.items())[:cap]:
            lines.append(f"    {dll:<24} {len(syms):>4}")
        if r["exports"]:
            lines.append(f"  exports  {len(r['exports'])}")
        for d in r["debug"]:
            if "pdb" in d:
                lines.append(f"  pdb      {d['pdb']}")
        sig = r["signature"]
        if sig.get("present"):
            lines.append(f"  signed   yes (cert table {sig['size']:,} bytes)")
        else:
            lines.append("  signed   no")
        ov = r["overlay"]
        lines.append(f"  overlay  {ov['size']:,} bytes at 0x{ov['offset']:x}")
        p = r["protector"]
        if p["named_sections"]:
            mark_parts = []
            for h in p["named_sections"]:
                mark_parts.append(f"{h['section']}→{h['suggests']}")
            lines.append(f"  protector {', '.join(mark_parts)}")
        if p["high_entropy_sections"]:
            name_parts = []
            for h in p["high_entropy_sections"][:6]:
                name_parts.append(f"{h['name']}(H={h['entropy']})")
            lines.append(f"  high-H   {', '.join(name_parts)}")
        if p["sparse_imports"]:
            lines.append(f"  NOTE     sparse import table ({p['import_count']}) — "
                         f"runtime resolution likely")
        print("\n".join(lines))
        print()
        if args.json:
            out = args.json / f"{path.name}.json"
            out.write_text(json.dumps(r, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
