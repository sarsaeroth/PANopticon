---
date: 2026-08-21
status: current
extends: docs/network-posture.md
---

# Network transparency: spoof it without the guest knowing it is spoofed

`docs/network-posture.md` decides *what* we do with traffic — decrypt, log, drop
by default. This decides *how it has to look while we do it*.

The requirement is the same one that governs the CPU and platform layers, moved
up the stack: **the guest must look like a functional computer on a functional
network.** Spoofed DNS that is detectably spoofed is worse than no DNS, because
a target that concludes it is being watched stops behaving like itself — which
destroys the observation we went to the trouble of enabling.

This is the network's version of `docs/transparency-inventory.md`, and it is
organised the same way: enumerated tells, each checkable.

## The illustration that makes the standard concrete

Windows checks its own connectivity, continuously, without being asked. NCSI
resolves `dns.msftncsi.com` and expects `131.107.255.255`, and fetches
`www.msftconnecttest.com/connecttest.txt` and expects exactly
`Microsoft Connect Test`.

Get either wrong and the OS puts **"No internet access"** in the tray. That is a
tell every process on the machine can read for free, produced by the operating
system itself, requiring no cleverness from the target. It is the network's
equivalent of a cleared VME bit: one small thing wrong, and the platform
announces itself.

So the standard is not "the target's requests succeed". It is "everything the
OS believes about its network is what it would believe on a real one".

## Tells, by layer

### DNS

| # | Tell | Requirement |
|---|---|---|
| D1 | every name resolves | Names that should not exist must return **NXDOMAIN**. Resolving a random 20-character label is the oldest sandbox check there is. |
| D2 | every name resolves to the *same* address | Distinct services need distinct, plausible addresses in unrelated ranges. |
| D3 | uniform, zero TTLs | Real TTLs vary by record and provider; they are not all 0, not all 300. |
| D4 | no CNAME chains, single A record | Large services return CNAME chains and several A records, often reordered per query. |
| D5 | localhost resolver | The configured resolver should be a plausible gateway or ISP address, not `127.0.0.1`. |
| D6 | sub-millisecond responses | Localhost latency where the internet should be. Needs deliberate delay. |
| D7 | no negative-cache behaviour, no SERVFAIL, ever | Real resolvers occasionally fail and time out. Perfection is anomalous. |

### TLS

| # | Tell | Requirement |
|---|---|---|
| T1 | our CA sits in the root store under an obvious name | Enumerating roots and finding an unrecognised issuer is a standard check. Naming it plausibly is mitigation, not a fix. |
| T2 | one certificate for every host | Per-host certificates with correct SANs, plausible issuers, sane validity windows — not 100-year, not expired, not all issued the same second. |
| T3 | proxy's TLS fingerprint | ServerHello cipher order, extensions and ALPN are a server fingerprint (JA3S). A Cloudflare-fronted service that suddenly negotiates like mitmproxy is visibly not itself. |
| T4 | revocation endpoints that do not answer | OCSP/CRL URLs in our certificates must resolve *and respond*. A cert whose OCSP responder times out is suspicious in a way a self-signed cert is not. |
| T5 | no certificate transparency | Real certificates for real domains appear in CT logs, and some clients check. We cannot forge this; see "unsolved". |
| T6 | uniform RTT and TTL | Every destination equidistant, every IP TTL identical. Real destinations vary. |

### Platform and neighbourhood

| # | Tell | Requirement |
|---|---|---|
| N1 | NCSI failing | Must satisfy the checks above; otherwise the OS advertises the problem. |
| N2 | no DHCP, static config | A lease with plausible values, a gateway that answers ARP, sane lease times. |
| N3 | nothing else on the LAN | A real network has neighbours: broadcast, mDNS, NetBIOS noise. Total silence is a tell. |
| N4 | wrong or unsynchronised time | NTP must work and the clock must be right — TLS validation depends on it, and a machine whose time is wrong is anomalous on its own. |
| N5 | Windows Update, telemetry and CRL endpoints never succeeding | A Windows box where *nothing* Microsoft ever works does not look like a Windows box in use. |
| N6 | MAC OUI `52:54:00` | QEMU's range. Already noted in the platform inventory; becomes live the moment a NIC exists. |

## We have a reference machine

The methodology that worked for the platform layer applies here. We lifted the
QEMU flag set from Proxmox rather than rediscovering it; the same move is
available for the network, and better, because the reference is the analyst's
own working Windows install.

Ground truth for every row above — real TTLs, real resolver behaviour, real
NCSI responses, real certificate chains, real RTT distributions — can be
harvested from a functioning machine instead of guessed at. **Harvest before
building the responder**, or we will implement plausible-sounding values and
discover they are wrong the way we discovered `BOCHS`/`BXPC` were wrong: from
the guest, late.

## Unsolved, and honest about it

- **T5, certificate transparency.** We cannot put a forged certificate in a
  public CT log. A client that requires SCTs and validates them cannot be
  intercepted, full stop. The mitigation is target-specific: patch the check,
  which requires reversing it.
- **T1, the root store.** Any interception CA is discoverable by enumeration.
  Plausible naming raises the bar; it does not remove the tell.
- **Pinning**, from `network-posture.md`: circular, and gated on the analysis
  capability rather than the network layer.

These three share a shape: they are not defeated by building a better network,
only by modifying the target. That is worth knowing before effort goes into the
network layer expecting it to solve them.

## Consequence for the build order

The responder is not "fakenet with our rules". It is a **simulated internet**
whose job is to be unremarkable, and being unremarkable is most of the work.

Suggested order, cheapest evidence first:

1. **Harvest ground truth** from the reference machine — the values in the tables
   above, measured rather than assumed.
2. **Satisfy NCSI**, and nothing else. If Windows says "Internet access", the
   OS itself has stopped announcing the problem, and that is the single highest
   ratio of tells-removed to work.
3. **DNS with real behaviour** — NXDOMAIN, varied TTLs, plausible addresses,
   deliberate latency.
4. **TLS with per-host certificates** and answering revocation endpoints.
5. **Only then** target-specific responders for whatever `vgc.exe` actually
   wants, which a `record-and-drop` run will tell us.
