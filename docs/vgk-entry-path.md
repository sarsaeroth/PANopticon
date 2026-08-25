---
date: 2026-08-22
status: findings
issue: pan-u0e.3
---

# vgk's entry path, and where the decision is made

Static, no execution. Tool: `tools/pe_trace.py`.

## The status vgk returns is decided by one call

`AddressOfEntryPoint` is `0x3dea13c` in `.riot1`, and the stub is unobfuscated:

```
push rbx/rcx/rdx/r8/r9 ; sub rsp,0x20
lea  rbx,[rip-0x8e]           ; descriptor immediately before the stub
mov  r8,rbx ; call 0x143de1e27
add  rsp,0x20 ; pop r9/r8/rdx/rcx
test eax,eax        ; je  0x143dea180
cmp  eax,0xd4494e49 ; je  0x143dea180
... resolve descriptor ...  jmp rax     ; the real entry
0x143dea180:  pop rbx ; ret
```

The `ret` returns **with EAX untouched**, so whatever
`call 0x143de1e27` returns *becomes* `DriverEntry`'s NTSTATUS. Two values are
treated as terminal — `0`, and the sentinel `0xd4494e49` — and anything else
falls through to the real entry.

That makes `0x143dea160` (`test eax, eax`) the single most informative address
in the driver for our purposes: whatever the guest reports as "failed its
initialization call" is the value in EAX at that instruction.

## The protection between here and there is mechanical

Two tricks, both resolvable without executing anything:

| trick | form |
|---|---|
| overlapping instruction | `eb ff` — a jump into its own second byte, so the real stream starts one byte on |
| split-constant computed jump | `lea rax,[rip+A]` / `lea rax,[rax-B]` / `jmp rax` — neither constant is the target |

`pe_trace.py` resolves both and follows the chain:

```
0x143dfdd41  eb ff       -> +1
0x143dfdd42  push; lea/lea/jmp -> 0x143e5cecc
```

(The second hop was verified by hand afterwards; the first attempt at the
arithmetic was wrong and the tool was right.)

## Where static stops being the cheap option

`0x143e5cecc` is where the real protection starts:

```
pushfq
lea rsp,[rsp-0x218]        ; 536-byte context frame
mov rax,[rsp+0x218] ...    ; wholesale context save
add al,r13b ; rol eax,1    ; MBA mixing
```

Large context frames plus mixed boolean-arithmetic is the regime
`docs/packer-identification.md` identified — obfuscated native code, not a
bytecode VM. Following it statically to the check is possible and slow.

**The dynamic observation is now much cheaper than continuing.** One breakpoint
at `0x143dea160` and one read of EAX gives the exact status the driver chose,
which names the failure instead of narrowing it. The harness already exposes a
gdbstub (`--debug`, port 1234), and the driver's load address is obtainable from
the loaded-module list.

That is the difference between bisecting platform attributes one boot at a time —
which has already cost this session three falsified hypotheses — and asking the
driver directly what it decided.

## Measured: what vgk actually returns

Read at runtime with `panda/plugins/vgkwatch`, TCG, Windows 10 guest, `vgk`
staged from the 2026-08-04 corpus and registered boot-start:

```
DriverEntry will return to 0xfffff8067996fff0
entry stub at 0xfffff8078332a13c
init call returned 0x00000001  -> real entry
*** DriverEntry returned 0xc0000365 ***
```

Three things follow.

**The protection layer succeeds.** The call at the stub returns `1` — neither
`0` nor the sentinel `0xd4494e49` — so the stub falls through to `jmp rax` and
into the real entry. Nothing in the packer's own path refuses. The intuitive
story, that an anti-cheat noticed the VM and bailed early, is wrong here.

**The refusal is the driver's own, and deliberate.** `0xC0000365` is
`STATUS_FAILED_DRIVER_ENTRY`, which is what the SCM maps to Win32 647. The
driver runs, decides, and answers.

**It declines to say why.** `STATUS_FAILED_DRIVER_ENTRY` is the generic "init
failed" code. A driver that could not find a device, or objected to the
platform, or failed a signature check has more specific statuses available and
did not use one. The absence of information is the design.

So the reason cannot be read off the status; it has to be traced. What makes
that tractable now is that the same instrument gives the load base each run
(`0xfffff8078332a13c` minus the static RVA `0x3dea13c`), so blocks executed
inside the image can be mapped back to file offsets for static analysis, even
though KASLR moves the base every boot -- it did, across three runs:
`0xfffff80225750000`, `0xfffff8065f082000`, `0xfffff8078311e000`.

## What runs before it refuses

Traced with `vgkwatch`'s in-image ring buffer (last 192 RVAs before the
return), load base `0xfffff807479d0000`:

**95,172 blocks execute inside the image** before `DriverEntry` answers. This is
not an early bail — the driver does substantial work and then declines.

**All of it is in `.grfn1`**, the 62 MB protected body. Nothing in the trace
falls in `.text`, `.riot0` or `.riot1`.

**The shape is a sequential page sweep.** Runs such as

```
029f9000 029f9808 029f9ffe 029fa002 029fa7ec 029fafb1 029faffe 029fb001
```

walk forward across consecutive page boundaries — blocks ending at `0xffe`/`0xffd`
and resuming at `0x001`/`0x002` — and the pattern repeats in roughly six
separate regions (`0x012c0…`, `0x029f7…`, `0x02b74…`, `0x037d2…`, `0x03a96…`,
`0x00cd7…`). Something is walking linearly through the image: an integrity
check over itself, or lazy decryption of those regions. Distinguishing the two
is the next question worth asking.

**The tail is an ordinary epilogue**, not the decision:

```
0x4261ac   restore r8/r10/r15/r13/r9/rbp/rdi/r11 from a 0x230-byte frame
0x426219   push [rsp+0x1f0] ; popfq        restore flags
0x426221   lea rsp,[rsp+0x230] ; jmp 0x277243
0x277243   add rsp,0x20 ; pop rbp ; ret    <- returns 0xC0000365
```

with opaque-predicate padding around it (`test rbp, r8` / `jno` to the next
instruction, a dead `pcmpestri`).

## The status is synthesized, not stored

`0xC0000365` appears **zero times** in the 68 MB file as a little-endian dword.
The value the driver returns is computed at runtime rather than embedded.

That is worth stating plainly because it forecloses the cheap approach: there is
no constant to search for, so the decision site cannot be found statically by
grep, and MBA is doing what it is designed to do. Locating it requires narrowing
the trace, not searching the file.

## The full section map, recovered from guest memory

Taken from a physical-memory dump of the guest after `DriverEntry` returned
`0xC0000365` (see `docs/windbg-setup.md` for how). Volatility lists `vgk.sys` in
**unloaded** modules at base `0xfffff807479d0000`, and two copies of its PE
header survive in freed-but-not-yet-reused pages:

- one with `ImageBase 0x140000000` — unrelocated, the file-cache copy
- one with `ImageBase 0xfffff807479d0000` — **relocated to the load address**,
  i.e. the header of the image that actually ran

Both agree on `SizeOfImage 0x4419000` and `TimeDateStamp 0x6a72aebb`, matching
the Aug-2026 build (`vanguard/binaries/2026-08-04/vgk.sys`).

| Section | VSize | RVA | RawSize | Chars |
|---|---|---|---|---|
| `.text` | `f3065` | `1000` | `f3200` | `68000060` |
| *(unnamed)* | `1000` | `f5000` | `1000` | `68000060` |
| `_ENTROPY` | `40` | `f6000` | `200` | `68000060` |
| `.rdata` | `dcf0` | `f7000` | `de00` | `48000040` |
| `.data` | `37598` | `105000` | `4400` | `c8000040` |
| `.pdata` | `2fa0` | `13d000` | `3000` | `48000040` |
| `.NT` | `6000` | `140000` | `6000` | `c8000040` |
| `.edata` | `4d` | `146000` | `200` | `40000040` |
| `INIT` | `ff8` | `147000` | `1000` | `c8000040` |
| `.stub0` | `3f2f4` | `148000` | `3f400` | `68000060` |
| `.riot2` | `4f0` | `188000` | `600` | `42000040` |
| `.rsrc` | `5dac` | `189000` | `5e00` | `42000040` |
| `.grfn1` | `3bad818` | `18f000` | `3bada00` | `60000060` |
| `.riot0` | `7a000` | `3d3d000` | `79600` | `c0000040` |
| `.riot1` | `661000` | `3db7000` | `660600` | `60000060` |
| `.reloc` | `1000` | `4418000` | `600` | `42000040` |

Two things this settles:

1. **The entry lands in `.riot1`.** `.riot1` spans RVA `0x3db7000`–`0x4418000`,
   which contains the entry `0x3dea13c` the vgkwatch plugin keys on. The
   unobfuscated stub lives in the last executable section, not the first.
2. **`.riot0` is the only large RW section** (`c0000040`, 0x7a000) and sits
   directly below `.riot1`. It is the natural candidate for unpack scratch or
   decrypted-state storage, and worth watching during the page-sweep.

An unnamed executable section at RVA `f5000` and a 64-byte `_ENTROPY` section
both sit immediately after `.text`; neither has been examined yet.

### What the dump does *not* settle

The first 64 bytes of `.grfn1` as they appear on disk occur **zero** times in the
4 GiB dump. That is consistent with in-place decryption during the sequential
page-sweep — but equally consistent with those pages having been freed on unload
and reused. A post-failure dump cannot tell the two apart. Deciding it requires
dumping while the driver is still loaded (`pan-e2s`).
