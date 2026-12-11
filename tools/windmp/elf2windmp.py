# Volatility 3 plugin: convert a QEMU ELF memory dump of a 64-bit Windows guest
# into a Windows full kernel crash dump (DUMP_HEADER64, DumpType 1) that
# WinDbg/kd open with -z.
#
# QEMU's own `dump-guest-memory format=win-dmp` needs a header the guest's
# vmcoreinfo (fwcfg) driver publishes, which puts a tell inside the target
# guest. This plugin builds the header on the host instead, from the kernel
# Volatility has already located in the ELF:
#   - DTB, PsLoadedModuleList, PsActiveProcessHead, KeNumberProcessors and
#     KUSER_SHARED_DATA from the kernel's symbols;
#   - KdDebuggerDataBlock, decoded in the output when the kernel keeps it
#     encoded (KdpDataBlockEncoded), so the debugger finds the KDBG tag;
#   - one CONTEXT per CPU from the ELF's NT_PRSTATUS notes, written into the
#     header (CPU 0) and into each KPRCB's ContextFrame, as QEMU's win-dmp
#     writer does;
#   - the physical memory runs from the ELF's PT_LOAD segments, copied page
#     for page after the 0x2000-byte header.
#
# Usage:
#   vol.py -p tools/windmp -f dump.elf elf2windmp.ElfToWinDmp --output dump.dmp
import logging
import os
import struct
import urllib.parse
import urllib.request
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements

vollog = logging.getLogger(__name__)

PAGE = 0x1000
HEADER_SIZE = 0x2000
MAX_RUNS = 43
LIVE_SYSTEM_DUMP = 0x161

# DUMP_HEADER64 field offsets (include/qemu/win_dump_defs.h, WinDumpHeader64).
H_MAJOR = 0x08
H_MINOR = 0x0C
H_DTB = 0x10
H_PFN = 0x18
H_PSLOADED = 0x20
H_PSACTIVE = 0x28
H_MACHINE = 0x30
H_NPROC = 0x34
H_BUGCHECK = 0x38
H_KDBG = 0x80
H_PHYSMEM = 0x88
H_CONTEXT = 0x348
H_EXCEPTION = 0xF00
H_DUMPTYPE = 0xF98
H_REQUIRED = 0xFA0
H_SYSTIME = 0xFA8
H_COMMENT = 0xFB0
H_UPTIME = 0x1030
H_PRODUCT = 0x1040
H_SUITE = 0x1044

# KDBG64 offsets used here (QEMU win_dump_defs.h KDBG_*_OFFSET64).
KDBG_OWNER_TAG = 0x10
KDBG_SIZE = 0x14
KDBG_MM_PFN_DATABASE = 0xC0
KDBG_KI_PROCESSOR_BLOCK = 0x218
KDBG_OFFSET_PRCB_CONTEXT = 0x338

CONTEXT_SIZE = 0x4D0
# CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS
CONTEXT_FLAGS = 0x00100007


def rol64(value, count):
    count = count % 64
    if count == 0:
        return value
    left = (value << count) & 0xFFFFFFFFFFFFFFFF
    right = value >> (64 - count)
    return left | right


def canonical(va):
    # Volatility reports kernel addresses with bits 63..48 cleared; the
    # kernel, the KDBG encoding and the debugger use the sign-extended form.
    if va & (1 << 47):
        return va | 0xFFFF000000000000
    return va


def file_offset_of(runs, phys):
    # Offset in the output dump of guest physical address phys.
    out = HEADER_SIZE
    for base_page, page_count, _file_off in runs:
        start = base_page * PAGE
        end = start + page_count * PAGE
        if phys >= start and phys < end:
            return out + (phys - start)
        out += page_count * PAGE
    return None


def write_virtual(out, runs, layer, va, data):
    # Write data at kernel virtual address va into the output dump, page by
    # page, through the kernel layer's translation.
    pos = 0
    while pos < len(data):
        addr = va + pos
        chunk = PAGE - (addr % PAGE)
        if chunk > len(data) - pos:
            chunk = len(data) - pos
        phys, _ = layer.translate(addr)
        off = file_offset_of(runs, phys)
        if off is None:
            raise ValueError("0x%x (phys 0x%x) is not in the dump" % (addr, phys))
        out.seek(off)
        out.write(data[pos : pos + chunk])
        pos += chunk


class ElfToWinDmp(interfaces.plugins.PluginInterface):
    """Writes a Windows full kernel crash dump from a QEMU ELF memory dump."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel64"],
            ),
            requirements.StringRequirement(
                name="output",
                description="Path of the crash dump to write",
                optional=False,
            ),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]
        phys_layer = self.context.layers[layer.config["memory_layer"]]
        base = kernel.offset

        # The ELF file behind the physical layer.
        location = phys_layer.config.get("location")
        lower = phys_layer
        while location is None:
            lower = self.context.layers[lower.config["base_layer"]]
            location = lower.config.get("location")
        elf_path = urllib.request.url2pathname(urllib.parse.urlparse(location).path)

        # Program headers: PT_LOAD runs and the PT_NOTE.
        runs = []
        skipped = []
        notes = b""
        with open(elf_path, "rb") as f:
            ehdr = f.read(64)
            if ehdr[:4] != b"\x7fELF" or ehdr[4] != 2:
                raise ValueError("%s is not a 64-bit ELF" % elf_path)
            e_phoff = struct.unpack_from("<Q", ehdr, 0x20)[0]
            e_phentsize = struct.unpack_from("<H", ehdr, 0x36)[0]
            e_phnum = struct.unpack_from("<H", ehdr, 0x38)[0]
            if e_phnum == 0xFFFF:
                # Extended numbering: the count is in section header 0's sh_info.
                e_shoff = struct.unpack_from("<Q", ehdr, 0x28)[0]
                f.seek(e_shoff + 0x2C)
                e_phnum = struct.unpack("<I", f.read(4))[0]
            f.seek(e_phoff)
            phdrs = f.read(e_phentsize * e_phnum)
            for i in range(e_phnum):
                p = phdrs[i * e_phentsize : (i + 1) * e_phentsize]
                p_type = struct.unpack_from("<I", p, 0)[0]
                p_offset = struct.unpack_from("<Q", p, 0x08)[0]
                p_paddr = struct.unpack_from("<Q", p, 0x18)[0]
                p_filesz = struct.unpack_from("<Q", p, 0x20)[0]
                if p_type == 4:
                    f.seek(p_offset)
                    notes = notes + f.read(p_filesz)
                if p_type == 1 and p_filesz > 0:
                    if p_paddr % PAGE != 0 or p_filesz % PAGE != 0:
                        # A device buffer, not RAM (the TPM CRB window at
                        # 0xfed40080 in QEMU's dumps). A dump run is whole pages.
                        vollog.warning("skipping PT_LOAD 0x%x+0x%x: not page aligned", p_paddr, p_filesz)
                        skipped.append("0x%x+0x%x" % (p_paddr, p_filesz))
                        continue
                    runs.append((p_paddr // PAGE, p_filesz // PAGE, p_offset))
        runs.sort()
        if len(runs) > MAX_RUNS:
            raise ValueError("%d memory runs, the header holds %d" % (len(runs), MAX_RUNS))
        total_pages = 0
        for run in runs:
            total_pages += run[1]

        # NT_PRSTATUS notes, one per CPU in CPU order. pr_reg starts at 112:
        # r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax
        # rip cs eflags rsp ss fs_base gs_base ds es fs gs.
        cpu_regs = []
        pos = 0
        while pos + 12 <= len(notes):
            namesz, descsz, ntype = struct.unpack_from("<III", notes, pos)
            name_end = pos + 12 + ((namesz + 3) & ~3)
            desc = notes[name_end : name_end + descsz]
            if ntype == 1 and descsz >= 112 + 27 * 8:
                cpu_regs.append(struct.unpack_from("<27Q", desc, 112))
            pos = name_end + ((descsz + 3) & ~3)
        if len(cpu_regs) == 0:
            raise ValueError("no NT_PRSTATUS notes in %s" % elf_path)

        # Kernel values.
        def sym(name):
            return base + kernel.get_symbol(name).address

        def read_u64(va):
            return struct.unpack("<Q", layer.read(va, 8))[0]

        dtb = layer.config["page_map_offset"]
        ps_loaded = sym("PsLoadedModuleList")
        ps_active = sym("PsActiveProcessHead")
        kdbg_va = sym("KdDebuggerDataBlock")
        nproc = struct.unpack("<I", layer.read(sym("KeNumberProcessors"), 4))[0]
        build = struct.unpack("<I", layer.read(sym("NtBuildNumber"), 4))[0] & 0xFFFF

        # Decode the KDBG in place when the kernel keeps it encoded.
        encoded_va = None
        try:
            encoded_va = sym("KdpDataBlockEncoded")
        except Exception:
            encoded_va = None
        is_encoded = False
        if encoded_va is not None:
            is_encoded = layer.read(encoded_va, 1) != b"\x00"
        raw_head = layer.read(kdbg_va, 0x18)
        if is_encoded:
            wait_never = read_u64(sym("KiWaitNever"))
            wait_always = read_u64(sym("KiWaitAlways"))
        decoded = bytearray()
        size = 0x18
        pos = 0
        while pos < size:
            value = read_u64(kdbg_va + pos)
            if is_encoded:
                value = value ^ wait_never
                value = rol64(value, wait_never & 0xFF)
                value = value ^ canonical(encoded_va)
                value = int.from_bytes(value.to_bytes(8, "little"), "big")
                value = value ^ wait_always
            decoded += struct.pack("<Q", value)
            pos += 8
            if pos == 0x18:
                size = struct.unpack_from("<I", decoded, KDBG_SIZE)[0]
                size = (size + 7) & ~7
                if size < 0x18 or size > 0x1000:
                    raise ValueError("KDBG size 0x%x after decoding (encoded=%s)" % (size, is_encoded))
        if decoded[KDBG_OWNER_TAG : KDBG_OWNER_TAG + 4] != b"KDBG":
            detail = "encoded=%s raw=%s kdbg=0x%x" % (is_encoded, raw_head.hex(), kdbg_va)
            if is_encoded:
                detail += " never=0x%x always=0x%x block=0x%x" % (wait_never, wait_always, encoded_va)
            raise ValueError("KDBG tag not found (%s)" % detail)
        mm_pfn_ptr = struct.unpack_from("<Q", decoded, KDBG_MM_PFN_DATABASE)[0]
        pfn_database = read_u64(mm_pfn_ptr)
        ki_processor_block = struct.unpack_from("<Q", decoded, KDBG_KI_PROCESSOR_BLOCK)[0]
        prcb_context_off = struct.unpack_from("<H", decoded, KDBG_OFFSET_PRCB_CONTEXT)[0]

        # KUSER_SHARED_DATA: time, uptime, product type, suite mask.
        kuser = 0xFFFFF78000000000
        interrupt_time = read_u64(kuser + 0x08)
        system_time = read_u64(kuser + 0x14)
        product_type = struct.unpack("<I", layer.read(kuser + 0x264, 4))[0]
        suite_mask = struct.unpack("<I", layer.read(kuser + 0x2D0, 4))[0]

        # One CONTEXT per CPU.
        contexts = []
        for regs in cpu_regs:
            r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8 = regs[0:10]
            rax, rcx, rdx, rsi, rdi, _orig, rip, cs, eflags, rsp = regs[10:20]
            ss = regs[20]
            ds, es, fs, gs = regs[23:27]
            ctx = bytearray(CONTEXT_SIZE)
            struct.pack_into("<II", ctx, 0x30, CONTEXT_FLAGS, 0x1F80)
            struct.pack_into("<6HI", ctx, 0x38, cs, ds, es, fs, gs, ss, eflags & 0xFFFFFFFF)
            struct.pack_into(
                "<17Q", ctx, 0x78,
                rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi,
                r8, r9, r10, r11, r12, r13, r14, r15, rip,
            )
            struct.pack_into("<I", ctx, 0x100 + 0x18, 0x1F80)
            contexts.append(bytes(ctx))

        # Header: 'PAGE' fill, as the kernel's own dump writer does.
        h = bytearray(b"PAGE" * (HEADER_SIZE // 4))
        h[0:8] = b"PAGEDU64"
        struct.pack_into("<II", h, H_MAJOR, 0xF, build)
        struct.pack_into("<QQQQ", h, H_DTB, dtb, pfn_database, canonical(ps_loaded), canonical(ps_active))
        struct.pack_into("<II", h, H_MACHINE, 0x8664, nproc)
        struct.pack_into("<IIQQQQ", h, H_BUGCHECK, LIVE_SYSTEM_DUMP, 0, 0, 0, 0, 0)
        struct.pack_into("<Q", h, H_KDBG, canonical(kdbg_va))
        physmem = bytearray(704)
        struct.pack_into("<IIQ", physmem, 0, len(runs), 0, total_pages)
        i = 0
        for base_page, page_count, _file_off in runs:
            struct.pack_into("<QQ", physmem, 16 + i * 16, base_page, page_count)
            i += 1
        h[H_PHYSMEM : H_PHYSMEM + 704] = physmem
        h[H_CONTEXT : H_CONTEXT + 3000] = bytes(3000)
        h[H_CONTEXT : H_CONTEXT + CONTEXT_SIZE] = contexts[0]
        h[H_EXCEPTION : H_EXCEPTION + 0x98] = bytes(0x98)
        struct.pack_into("<IIQQ", h, H_DUMPTYPE, 1, 0, HEADER_SIZE + total_pages * PAGE, system_time)
        comment = b"PANopticon elf2windmp from " + os.path.basename(elf_path).encode()
        h[H_COMMENT : H_COMMENT + 128] = comment[:127].ljust(128, b"\x00")
        struct.pack_into("<QIIII", h, H_UPTIME, interrupt_time, 0, 0, product_type, suite_mask)

        # Header, then every run copied from the ELF.
        out_path = self.config["output"]
        with open(out_path, "wb") as out:
            out.write(h)
            with open(elf_path, "rb") as f:
                for base_page, page_count, file_off in runs:
                    f.seek(file_off)
                    left = page_count * PAGE
                    while left > 0:
                        n = 64 * 1024 * 1024
                        if n > left:
                            n = left
                        out.write(f.read(n))
                        left -= n

            # Patch the image: decoded KDBG, encoding flag off, and each CPU's
            # context in its KPRCB's ContextFrame.
            write_virtual(out, runs, layer, kdbg_va, bytes(decoded))
            if is_encoded:
                write_virtual(out, runs, layer, encoded_va, b"\x00")
            cpu = 0
            while cpu < len(contexts) and cpu < nproc:
                prcb = read_u64(ki_processor_block + cpu * 8)
                context_va = read_u64(prcb + prcb_context_off)
                write_virtual(out, runs, layer, context_va, contexts[cpu])
                cpu += 1

        yield (0, ("Output", out_path))
        yield (0, ("Runs", str(len(runs))))
        yield (0, ("Pages", str(total_pages)))
        yield (0, ("Skipped PT_LOAD", " ".join(skipped)))
        yield (0, ("MinorVersion (build)", str(build)))
        yield (0, ("DTB", hex(dtb)))
        yield (0, ("KdDebuggerDataBlock", hex(canonical(kdbg_va))))
        yield (0, ("KDBG was encoded", str(is_encoded)))
        yield (0, ("PfnDatabase", hex(pfn_database)))
        yield (0, ("Processors", "%d (ELF has %d CPU notes)" % (nproc, len(cpu_regs))))
        yield (0, ("CPU0 rip", hex(cpu_regs[0][16])))

    def run(self):
        return renderers.TreeGrid(
            [("Field", str), ("Value", str)],
            self._generator(),
        )
