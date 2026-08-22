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

## The determinism is within a file, not across files

**Correction.** This document previously claimed the equality leak allowed
comparing records *between* logs, and that a cross-log differential could
localise the `vgk` failure without decryption. That is wrong, and testing it
showed why.

Two logs written by our own guest, from the same failure, on the same machine,
minutes apart, share **8 bytes** — the header and nothing else. Everything from
offset 8 diverges immediately. So there is per-file keying: a nonce, an IV or a
seed that changes per log.

The determinism measured earlier is real but local. *Within* one file the same
plaintext yields the same ciphertext, which is why records repeat verbatim at
the 296-byte stride. *Across* files nothing lines up, so ciphertext from our
guest cannot be compared against ciphertext from the corpus.

What survives of the idea is weaker and still useful: structure can be compared
even when content cannot. Our failing `vgk` logs are 722-796 bytes; the smallest
working log in the corpus is 4,460 and the median is 61,102. The driver writes
its first few records and stops, so whatever it objects to, it reaches early.

## The header carries a build identifier

Bytes 4..8 are not random. Across the 218 corpus logs there are 41 distinct
values, and they cluster by date:

| value | count | date range |
|---|---|---|
| `bcda1c60` | 86 | 2026-05-04 .. 2026-06-27 |
| `00000000` | 59 | spans the whole range |
| `ffffffff` | 18 | 2026-07-21 .. 2026-08-04 |
| `07a8046f` | 10 | 2026-08-05 .. 2026-08-17 |

Our guest, running the 2026-08-04 binaries, writes `07a8046f` — the same value
the reference machine wrote over 2026-08-05..17. That is a useful confirmation
in its own right: **the staged install produces headers matching the real one
for the same build**, so the staging is faithful at least this far.

`00000000` and `ffffffff` spanning everything look like sentinels rather than
build ids, so the field is not purely a version.

## Not yet established

Whether the transform is a block cipher in ECB, a stream cipher with a reused
keystream, a keyed hash chain, or a compression scheme with a static
dictionary. The 8-byte block repetition is suggestive of a 64-bit block cipher
in ECB, which would be an odd choice in modern code, so it should not be
assumed. Entropy at 6.83 rather than ~8.0 argues against any of the strong
options and toward something homegrown.
