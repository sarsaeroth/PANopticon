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
| T1 | our CA **looks like a tool** rather than like an enterprise | See "the CA is not the problem people assume" below. Not "an extra root exists" — that is normal — but *what it looks like*. |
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
- ~~**T1, the root store.**~~ **Downgraded — see below.** An interception CA is
  discoverable, but discoverability is not the same as suspicion.
- **Pinning**, from `network-posture.md`: circular, and gated on the analysis
  capability rather than the network layer.

These three share a shape: they are not defeated by building a better network,
only by modifying the target. That is worth knowing before effort goes into the
network layer expecting it to solve them.

## The CA is not the problem it first appears

An earlier version of this document treated "our CA is in the root store" as a
tell that could only be mitigated. That was wrong twice over.

**Self-signed is not a signal.** Every trust root is self-signed — that is what
being a root means. DigiCert's is, Microsoft's is. The question is never
"is it self-signed" but "is it one I recognise, and does it look the part".

**Intercepted TLS is the normal state of a managed fleet.** Zscaler, Netskope,
Palo Alto, Forcepoint, Cisco, and countless in-house CAs sit in the root store
of an enormous number of legitimate corporate Windows machines, breaking and
re-issuing TLS as designed policy. Users install certificates for VPN
authentication and proxy egress as routine IT.

So a driver cannot treat "there is a non-public root and TLS is being
intercepted" as evidence of analysis, because that state describes a large
share of its own paying customers. An EDR that did so would fail across
enterprise deployments — the environments it is most sold into.

What this changes:

- The goal is **not** to avoid an extra CA. It is to have one that does not
  stand out.
- What stands out is a certificate that looks like a *tool*: mitmproxy's
  default issuer is literally `mitmproxy`, and every analyst who has ever used
  it has that string in a root store somewhere.

### Consistency matters more than realism

There are two stories we could tell, and the cheap one is much more convincing.

**Story A — "this machine is behind a corporate TLS proxy."** All leaf
certificates are issued by one intermediate under one root, with uniform
properties. That uniformity is *correct*, because that is exactly what a
corporate MITM produces. A Zscaler-intercepted connection to Google presents a
Zscaler certificate, not Google's.

**Story B — "this is the real internet."** Then every leaf must match its
issuer's real characteristics, and the ground-truth capture shows how much that
varies: Microsoft ~1-year validity with an OCSP URL and 7 SANs, Google ~12-week
validity with no OCSP and 1 SAN. Matching that per-issuer is a great deal of
work to get consistently right.

**Story A is the one to tell**, and the flavour matters less than an earlier
draft of this document claimed.

That draft argued a corporate proxy root is unremarkable on a corporate laptop
but odd on a consumer gaming rig, and suggested wearing an antivirus costume
instead for consumer targets. That reasoning is out of date. BYOD and zero-trust
access mean personal machines routinely carry organisational roots — a personal
laptop with a university or employer CA installed for VPN authentication is
ordinary, not exotic. The clean split between "managed" and "personal" machines
has not existed for years.

And impersonating a *named product* is actively worse, because it creates
corroboration requirements. Claim to be Avast's HTTPS scanner and Avast should
be installed, with its services, drivers and files present; anything checking
finds an inconsistency we then have to maintain. A certificate belonging to a
plain organisation needs no supporting evidence anywhere else on the system.

This is the same principle that chose `System manufacturer` / `System Product
Name` for SMBIOS in `docs/transparency-inventory.md`: **generic beats specific,
because generic impersonates nobody and has nothing to contradict.**

So: one organisational CA, used everywhere, corroborated by nothing because it
needs nothing. Where a name is required, the lab is **Pellier Systems
Research**.

### What the CA has to look like

- A plausible organisation name, and specifically **not** a tool name.
- Era-appropriate crypto: RSA-4096 or ECDSA P-384 for a root, sensible for the
  intermediate.
- A validity window that started in the past. Roots live 10–25 years; one issued
  this morning and expiring in a decade is odd.
- **A proper hierarchy: root → intermediate → leaf.** Real corporate
  interception signs from an intermediate. A root signing leaves directly is
  unusual and is itself the tell.
- Correct extensions — `basicConstraints CA:TRUE` with a `pathLen`, `keyUsage`
  of `keyCertSign`/`cRLSign`, subject key identifiers — and CRL/OCSP
  distribution points that **resolve and answer inside our simulated network**.
- Serial numbers with real entropy.

### What actually defeats us is still pinning

Worth keeping in proportion. A target that wants to resist interception does not
enumerate the root store — that signal is weak and full of false positives, for
the corporate reasons above. It **pins**, and then our certificate is never
consulted at all.

So store-walking is the check we can defeat by looking unremarkable, and pinning
is the one we cannot. Effort spent on certificate plausibility is worthwhile and
bounded; it does not touch the harder problem.

**Open, and answerable by the platform:** whether Vanguard specifically walks
the root store, pins, or neither. That is an observation to make once we can
watch it, not something to assume in either direction.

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
