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
