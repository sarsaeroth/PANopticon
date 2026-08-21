---
date: 2026-08-21
status: reference capture
source: the analyst's working Windows/Comcast connection, measured from WSL
regenerate: tools/netharvest/harvest.py
---

# Network ground truth

Measured values for the tells in `docs/network-transparency.md`, so the
simulated network is built against numbers rather than plausible-sounding
guesses. Raw capture: `network-ground-truth.json`.

## NCSI — the exact values the OS checks against itself

| check | value |
|---|---|
| `dns.msftncsi.com` | **`131.107.255.255`** (NOERROR) |
| `connecttest.txt` body | **`Microsoft Connect Test`** — exactly 22 bytes, no trailing newline |
| `Content-Type` | `text/plain` |
| `Cache-Control` | `max-age=30, must-revalidate` |

`max-age=30` matters: Windows re-checks roughly every 30 seconds, so the
responder serves this continuously, not once.

## DNS shape — the thing a naive responder gets wrong

| name | A records | CNAMEs | TTL range (s) | rtt (ms) |
|---|---:|---:|---|---:|
| `www.microsoft.com` | 1 | 2 | 18–1108 | 13.54 |
| `www.google.com` | 8 | 0 | 263–263 | 10.57 |
| `outlook.office365.com` | 8 | 3 | 9–248 | 12.84 |
| `ocsp.digicert.com` | 1 | 4 | 31–7725 | 11.66 |
| `time.windows.com` | 1 | 1 | 323–1114 | 11.23 |

Nothing here is uniform. A-record counts run 1–8, CNAME chains reach 4 deep,
and TTLs span **9 to 7725 seconds** in a five-name sample. A
responder answering one A record with a fixed TTL is identifiable at a glance.

- **NXDOMAIN**: `rsjjritdblefwnnlptof.com` → `NXDOMAIN` ✓ — names that
  should not exist must not resolve.
- **Resolver latency**: 10.4–16.96 ms over 8 samples. Not sub-millisecond;
  the responder needs deliberate delay in this band.

## TLS — real chains are not uniform either

| host | version | issuer CN | validity | SANs | OCSP | handshake (ms) |
|---|---|---|---|---:|---|---:|
| `www.microsoft.com` | TLSv1.3 | Microsoft TLS G2 RSA CA OCSP 04 | Jan 22 19:55:21 2026 GMT → Jan 17 19:55:21 2027 GMT | 7 | ['http://oneocsp.microsoft.com/ocsp'] | 121.76 |
| `www.google.com` | TLSv1.3 | WR2 | Aug  5 20:44:34 2026 GMT → Oct 28 20:44:33 2026 GMT | 1 | — | 77.3 |

The differences are the point:

- **Validity windows differ by an order of magnitude** — Microsoft ~1 year,
  Google ~12 weeks. Short-lived certificates are now normal, so issuing uniform
  1-year certs for everything is itself anomalous.
- **SAN counts differ** (7 vs 1).
- **OCSP is present for one and absent for the other.** Google's short-lived
  certs carry no OCSP URL. So "every certificate has an OCSP responder" is as
  wrong as "none does" — it depends on the issuer being imitated.

## Path characteristics

| host | IP TTL | rtt min/avg/max/mdev |
|---|---:|---|
| `www.microsoft.com` | 51 | 33.002/34.042/36.380/1.360 ms |
| `www.google.com` | 114 | 18.732/21.945/23.685/1.983 ms |
| `1.1.1.1` | 54 | 18.800/21.757/24.809/2.295 ms |

Observed TTLs of 51, 114, 54 imply different initial values and hop counts.
Giving every simulated destination an identical TTL and RTT is tell **T6**, and
these are the numbers to vary against.

## Still needs measuring on Windows itself

Marked in the capture as `NEEDS-WINDOWS`; they cannot be observed from WSL:

- Windows stub resolver caching and negative-cache behaviour.
- NCSI's exact request headers and User-Agent as Windows emits them.
- The certificate chain as CryptoAPI validates it — root store contents and any
  CT enforcement.

Also noted: these TTLs came through the WSL resolver, so absolute values are
upstream minus cache age. The **shape** — variance, chain depth, multi-A — is
representative; the absolute numbers are not.
