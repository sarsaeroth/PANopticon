---
date: 2026-08-22
status: findings
issue: pan-u0e.4
---

# Vanguard's own logs: structure, and what it leaks

All 218 logs in the 2026-08-04 corpus are binary — 161 `vgc_*`, 57 `vgk_*`.
None are plaintext. But they are not opaque either, and one property is
useful immediately.

## Structure

| | |
|---|---|
| magic | `70 76 70 76` — ASCII `pvpv` — on both `vgc` and `vgk` logs |
| overall entropy | **6.83** bits/byte |
| record stride | **296 bytes** |
| block granularity | 8 bytes — 608 blocks in the sample, only 231 distinct |

Entropy of 6.83 is the interesting number. Strong encryption and good
compression both sit at ~8.0. Something structured and repetitive is being
encoded, and whatever transform is applied is not hiding that.

## Deterministic, and that leaks

XOR-ing the file against itself at the 296-byte stride yields **33% zero
bytes**. Random data gives 0.4%. So consecutive records are frequently
byte-identical.

The clearest single sign is the block `000000000000d0e4`, which occurs 12 times
at a fixed offset within the record. Six zero bytes recurring at a fixed
position does not happen under encryption with a per-record nonce.

So: **the same plaintext produces the same ciphertext.** Whatever the transform
is, it is deterministic across records and across runs.

## Why that matters before anyone breaks it

Equality leaks. Two logs can be compared for *which records they share* without
decrypting either. That is enough to do differential analysis:

- take a log from a working install (the corpus has 218)
- take a log from our staged guest, where `vgk` refuses with 647
- records present in one and absent in the other localise the divergence

The failure record does not have to be readable to be **found**. Reading it is
a separate and much larger job — it means reversing the logging path in 68 MB
of MBA-obfuscated native code — and it is not a prerequisite for the
differential.

## Not yet established

Whether the transform is a block cipher in ECB, a stream cipher with a reused
keystream, a keyed hash chain, or a compression scheme with a static
dictionary. The 8-byte block repetition is suggestive of a 64-bit block cipher
in ECB, which would be an odd choice in modern code, so it should not be
assumed. Entropy at 6.83 rather than ~8.0 argues against any of the strong
options and toward something homegrown.
