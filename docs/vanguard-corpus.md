---
date: 2026-08-17
status: current
---

# Vanguard binary corpus

`vanguard/binaries/` is gitignored (210 MB+ per build). This page is the tracked
record of what the corpus holds, so the contents are auditable from version
control without the binaries themselves being in it.

## Layout

```
vanguard/binaries/
  *.exe *.sys *.dll          2026-05-14 corpus (migrated from ~/cerg/vanguard)
  Logs/                      22 runtime logs, Apr-May 2026
  2026-06-23/                vgrl.dll only, from C:\Riot Games\Riot Client\
  2026-08-04/                snapshot of the live host install
    *.exe *.sys *.dll *.ico
    Logs/                    218 runtime logs, through 2026-08-17
    MANIFEST.sha256          226 entries, all files above
```

## Provenance

The `2026-08-04/` snapshot was copied on 2026-08-17 from
`/mnt/c/Program Files/Riot Vanguard/` on the Windows host under this WSL
instance — a live, actively-running install (logs written through 2026-08-17
16:02). All 8 binaries verified sha256-identical to source after copy.

**Verification (2026-08-21).** All 226 entries verify. The manifest originally
listed the 218 log files by bare filename while they live in `Logs/`, so a plain
`sha256sum -c` reported 218 failures against an intact corpus — alarming and
wrong. Paths are now relative to the snapshot root and `sha256sum -c
MANIFEST.sha256` passes clean from that directory; the original is kept beside
it as `MANIFEST.sha256.orig`.

**The live install is an upstream, not a working copy.** It self-updates, so
analyze the dated snapshot; re-snapshot into a new dated directory when a newer
build appears rather than overwriting.

Reading these files is inert. Anything involving *running* Vanguard is governed
by `vanguard/vault/internals/operational-isolation.md`, whose posture is
`REVISIT-PENDING` and has not been re-decided since the 2026-05-14 migration.

## Builds

| File | 2026-05-14 | 2026-08-04 | delta |
|---|---:|---:|---:|
| `vgk.sys` | 53,793,336 | 71,811,416 | +33.5% |
| `vgc.exe` | 66,393,768 | 92,450,184 | +39.2% |
| `vgm.exe` | 13,517,496 | 27,744,448 | +105.2% |
| `vgtray.exe` | 4,148,120 | 7,335,944 | +76.9% |
| `vgrl.dll` | 3,224,528 | 3,281,352 | +1.8% |
| `log-uploader.exe` | 4,273,648 | 4,274,200 | +0.01% |
| `uninstall.exe` | — | 178,256 | new |
| `installer.exe` | 4,460,576 | — | May only |
| `vgc.exe.old` | 55,767,304 | — | May only |
| `vgtray.exe.old` | 4,148,120 | — | May only |

Note `vgtray.exe` and `vgtray.exe.old` in the May corpus are byte-for-byte
different despite identical size (`47f260db…` vs `b522bced…`) — a same-size
rebuild, so that `.old` pair is a narrow diff. The May-to-August delta is the
wide one.

### sha256 — 2026-05-14

```
2f0b8ead6d0daf9cf92696c5829ef53db4a07b002917766e9c10dd1ca4307f4b  vgk.sys
d572f9c2ee197e172580521defc4bc1722aa099534c51f298e44062a6be52e64  vgc.exe
129edafa5af9b1cc61e0bea02ed142aa1361a1c6ec45d861cb773dca7090bc3e  vgc.exe.old
6b95e3d4b11b374ebfc3de638592cf61b19981c79d6ddb837407a978bbdcd0e7  vgm.exe
47f260db7183f12316214cc89e7535fcf168854549c992b49669c201cef4f40f  vgtray.exe
b522bced3ec7911f838509addeff85560194439b2747fa598765a5af302d18a3  vgtray.exe.old
2f8e2f035659d830d5a5f144138ae9402aeacc266737a28955adced74bd2d07d  vgrl.dll
79ce42b9d0118d4df1c0824fe0b8ed28a6973df7ad36b6cbea8f6871152ad499  log-uploader.exe
26cd23c792f0b7378736103f32229071035223272de52ffb721ca923a974d609  installer.exe
```

### sha256 — 2026-08-04

```
e9425d17bcf0656af3336702f0b2fbf144b95a188720ff14331c0943926a1576  vgk.sys
0574654b29e8bcaa37894201a62d39935ef0f540b4da42064bb32673013f6a91  vgc.exe
2ef901425f1c9904824e1b1683b5704489a7f6ac7496f90a1339ec087dd8d050  vgm.exe
095cb4ea5c07ca49554ebb2bfbc4749f74ea8acc9dcd1825f73b840e98889d74  vgtray.exe
ba357a2c983f0ae1392d15fcb2e01669783b1132b6f914c9964b8d439657f58f  vgrl.dll
32ae2db27fa5cfd348a90fa9dbeb08433f8f8161e9de5aeb0ee58a8a11d56e61  log-uploader.exe
d23d5c9f8ade3be30632835df306e17031a029d4b5942b5874dc89d459cb502f  uninstall.exe
86ffb7a15202324679921dddfe6f91e1273061e5a33669b4ebfa49dc92b85965  vgc.ico
```

Per-log hashes are in `2026-08-04/MANIFEST.sha256`.

## Why the second build matters

The vault's Track A (`vanguard/vault/index.md`) lists `*.exe.old` vs `*.exe`
diffs as a deliverable for mapping recent surface changes. The `.old` pairs in
the May corpus are same-size rebuilds — narrow. The May-to-August pair is a
three-month delta across the whole family, and the growth is uneven: `vgm.exe`
doubled and `vgtray.exe` grew 77% while `vgrl.dll` and `log-uploader.exe` barely
moved. That distribution is itself a pointer at where recent development went.

It also means Stratum-C work (PLAN.md §4, Phase 5) can target the current
shipping build rather than a stale one.


## Search for older builds (2026-08-17)

Swept this machine for Vanguard versions predating the 2026-05-14 corpus.
**No older `vgk.sys` exists anywhere reachable.** Checked and empty:

- `C:\Windows\System32\DriverStore\FileRepository` — no Vanguard package.
  Expected: Vanguard is a service driver installed to Program Files, not a PnP
  driver package, so the DriverStore never holds it.
- `C:\Windows.old` — absent. `$Recycle.Bin` — no Vanguard artifacts.
- `System Volume Information` (restore points / shadow copies) — ACL-denied.
- `Amcache.hve` and `Prefetch` — inaccessible from WSL; these would have given a
  version *timeline* (Amcache records SHA1 per executed PE) even without binaries.
- `home.tar.gz` / `datadisk.tar.gz` / `datasets.tar.gz` — the only Vanguard paths
  in any manifest are `PANopticon/vanguard/binaries/*`, i.e. the same 2026-05-14
  corpus already held. The VM contained nothing older.

**One new build point was recovered:** `C:\Riot Games\Riot Client\vgrl.dll`,
dated 2026-06-23, `c11770bbd96ad337…`, 3,269,464 bytes — between the May and
August copies. The Riot Client ships its own `vgrl.dll` separately from the
Vanguard install directory. Probed: same regime as its neighbours (`.text` and
`.stub0` not file-backed, `.stub1` native, no dispatch table). `.text` virtual
size grows 62,368 → 142,388 → 155,844 across the three dates.

Also present but not Vanguard: `C:\Riot Games\Riot Client.old\
RiotClientServices.exe.old.old`, 75.6 MB, dated 2026-04-02 — the oldest Riot
artifact on the machine.

## The runtime logs are encrypted

Both `vgc_*.log` and `vgk_*.log` open with the magic `pvpv` followed by
high-entropy data in repeating block structure. They are not plaintext. The
vault's note that `Logs/` is "useful as ground-truth signal" assumes readable
logs and needs revising.

This is a tractable target rather than a dead end: `log-uploader.exe` is one of
the four **unprotected** binaries in the corpus (ordinary compiled code, ~19%
branch density, no MBA) and its whole job is handling these files. The log format
and key derivation should be readable straight out of its disassembly.
