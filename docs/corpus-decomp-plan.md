# Decompiling the Riot corpus: what each binary actually needs

Measured per section with windowed entropy (4 KB windows) across all seven
ingested binaries, 207 MB total. The corpus does not need one approach; it needs
three, and one of them is currently blocked.

> A caveat on the classifier: `.pdata` and `.reloc` sit at a uniform H≈5.3 and a
> naive rule calls that "MBA native". They are structured tables — exception
> records and base relocations — and their uniformity is expected. Only
> executable sections are classified below.

## Tier 1 — plain code, decompilable now

| binary | section | size | H range |
|---|---|---:|---|
| `vgtray.exe` | `.text` | 3,397,120 | 5.056 – 7.958 |
| `log-uploader.exe` | `.text` | 3,015,168 | 4.943 – 7.977 |
| `uninstall.exe` | `.text` | 77,312 | 6.111 – 6.517 |

Ordinary compiled code with embedded data. No MBA, no encryption. These need no
trace and no simplifier — a decompiler alone gets close to source.

## Tier 2 — MBA-obfuscated but present in the file

| binary | section | size | H range | spread |
|---|---|---:|---|---:|
| `vgk.sys` | `.grfn1` | 62,577,152 | 5.449 – 6.427 | 0.978 |
| `vgk.sys` | `.riot1` | 6,686,208 | 3.334 – 7.499 | 4.165 |
| `vgc.exe` | `.riot1` | 6,709,393 | 3.356 – 7.953 | 4.597 |
| `vgm.exe` | `.riot1` | 6,709,248 | 3.355 – 7.955 | 4.600 |

`vgk.sys .grfn1` is the flagship case and the one already working: uniformly
MBA, statically readable, and the trace-anchored pipeline recovers C from it.

## Tier 3 — encrypted at rest, blocked on runtime capture

| binary | section | size | H range |
|---|---|---:|---|
| `vgc.exe` | `.text` | 4,525,568 | 7.945 – 7.965 |
| `vgc.exe` | `.data`, `.pdata` | 238,080 | 7.946 – 7.964 |
| `vgm.exe` | `.text` | 3,458,560 | 7.943 – 7.966 |
| `vgm.exe` | **`.grfn1`** | 14,910,464 | 7.947 – 7.964 |
| `vgm.exe` | `.data`, `.pdata` | 186,368 | 7.947 – 7.962 |

Flat H≈8.0 across whole sections is ciphertext. **No static technique recovers
this** — the code is not in the file.

The asymmetry is the interesting part: **`vgk.sys` is the least protected
component.** Its `.grfn1` is MBA plaintext, while `vgm.exe`'s `.grfn1` at the
same 14.9 MB is fully encrypted. The kernel driver ships readable; the usermode
services do not.

## Consequence for the goal

Full source-approximating decompilation of the whole corpus is **not reachable
statically**. Tiers 1 and 2 are; Tier 3 requires capturing plaintext from memory
while `vgc.exe`/`vgm.exe` run.

That defeat is already built and validated — `capture_unpack.py` recovered a
packed payload byte-exact from a ground-truth packer without knowing its key,
algorithm, or schedule, by detecting control transfer into writable memory. What
it has never been pointed at is a live Riot usermode process, and doing so means
running Vanguard's user-mode stack rather than just loading the driver.

Order of work:

1. **Tier 1** — decompile outright. No obfuscation, no trace needed.
2. **Tier 2** — extend the working `vgk.sys` pipeline across `.riot1` and the
   other `.riot1` sections.
3. **Tier 3** — apply the unpack capture to `vgc.exe`/`vgm.exe` at runtime.
