---
date: 2026-08-21
status: recommendation
relates: docs/network-posture.md, docs/network-transparency.md, pan-h8g.2
---

# FakeNet-NG: adopt the listeners, keep the policy

Evaluated at source level against `docs/network-posture.md`. Latest upstream
commit May 2026, so this is a live project, not a salvage job.

**Recommendation: adopt it as the responder substrate, and do not let it own
containment or identity.**

## What it does well, and what that saves us

| capability | assessment |
|---|---|
| Protocol listeners: HTTP(S), DNS, SMTP, FTP, TFTP, POP, IRC, BITS, raw TCP/UDP | Direct reuse. This is the bulk of the work we would otherwise write. |
| Proxy listener with protocol autodetection on unknown ports | Genuinely valuable. Answers correctly without being told what a port is. |
| **TLS: SNI-driven dynamic leaf generation signed by a local CA** | The right mechanism, and better than the "static cert" its directory listing suggests. `sni_callback()` mints a per-hostname leaf on demand. |
| **CRL generation, with `crlDistributionPoints` and an HTTP webroot to serve it** | Added April 2026 (PR #223). Upstream is thinking about the same revocation-check realism we are. |
| MultiHost mode (Linux, NFQUEUE at `PREROUTING` raw) | Mandatory for us -- see below. |
| `DumpPackets` pcap output | Useful, but see the recording gap. |

## The disqualifying gap: it cannot drop

Checked in `fakenet/diverters/linux.py` rather than inferred from docs. All three
paths -- `handle_nonlocal`, `handle_incoming`, `handle_outgoing` -- end in
`nfqpkt.accept()`. There is no `NF_DROP`, no conditional discard, no code path
that withholds a packet.

The blacklists are not a deny mechanism. `BlackListPortsTCP/UDP`,
`ProcessBlackList` and `HostBlackList` cause matching traffic to be **forwarded
to the real destination, unaltered**. That is the opposite of our default:

> Default is **simulate**. Absence of a rule is never "allow"; egress fails
> closed.

FakeNet's model is *default redirect, explicit exempt-to-internet*. Ours is
*default deny, explicit allow*. With `RedirectAllTraffic: Yes` nothing escapes in
practice, but the guarantee is then a property of the config being right rather
than of the architecture, and a blacklist entry silently becomes uncontrolled,
unrecorded, undecrypted egress.

Our three dispositions map badly onto it:

| our disposition | FakeNet |
|---|---|
| simulate | native -- this is what it is for |
| **record-and-drop** | **not expressible.** It answers locally or forwards; it never consumes-and-discards |
| allow-and-record | half: blacklist forwards, but unaltered, so not decrypted and not recorded as plaintext |

### The fix is to not ask FakeNet for it

Containment belongs to the network namespace and the host firewall, not to the
responder. Run FakeNet inside a netns with **no route out**; default-deny at the
namespace boundary. Then:

- *simulate* is FakeNet answering, which is all it ever does;
- *record-and-drop* is FakeNet terminating TLS and logging, with the drop being
  the absence of any route -- structural, not policy;
- *allow-and-record* is an explicit route plus rule we add per run, with our own
  recording on the way out.

This is better than patching FakeNet: it restores the *structural* guarantee the
old no-NIC posture had, instead of a policy guarantee that depends on a config
file. FakeNet becomes a responder, never a gate.

## Identity: the CA is swappable, the leaf profile is not

`Static_CA` / `ca_cert` / `ca_key` let us supply our own CA, so the CA subject is
ours -- important, because upstream's default is `CN="fakenet.flare"`, which
names the analysis tool in every certificate the target sees.

Leaf attributes are hardcoded in `ssl_utils/__init__.py` and not configurable:

| attribute | upstream value | problem |
|---|---|---|
| serial | `random.randint(1, 0x31337)` | ~18 bits. CA/B Forum requires >=64 bits of entropy; a 3-byte serial is anomalous on inspection |
| validity | `300 * 24 * 60 * 60` (~300 days), fixed | uniform across every host. Our ground truth has Microsoft ~1yr and Google ~12wk -- one fixed lifetime is itself a tell |
| C | `"US"`, fixed | fine alone, uniform in aggregate |
| O | not set | real leaf certs generally carry one |
| key | RSA 2048 | unremarkable, keep |

These are a small patch to the leaf-generation path, and plausibly upstreamable
since none of it is load-bearing for FakeNet's own use case.

## Response realism: still ours

Upstream DNS answers everything with one address:

```
ResponseA:   192.0.2.123      <- TEST-NET-1, a documentation prefix
ResponseMX:  mail.evil2.com
ResponseTXT: FAKENET
```

Configurable, but single-valued: one A record for every name, no CNAME chains,
no TTL variation. `docs/reference/network-ground-truth.md` measured the real
distribution -- A-counts 1-8, CNAME chains up to 4 deep, TTLs 2-9024s -- and a
uniform responder fails exactly that comparison. The ground-truth-driven DNS
responder stays on our side of the line, as does the NCSI responder (`pan-h8g.2`).

## Deployment note

`NetworkMode` must be set to **MultiHost** explicitly. Upstream changed the
default to SingleHost in May 2026, and SingleHost is disqualifying for us: it
means a WinDivert driver and a Python process running *inside* the guest, which a
kernel-mode anti-cheat sees immediately. MultiHost keeps all interception outside
the guest, which is the only arrangement compatible with the target class.

Per-process filtering (`ProcessWhiteList`/`BlackList`) does not exist in
MultiHost, which costs us nothing -- the whole VM is the subject.

## Net effect

Adopting this removes the protocol-listener and TLS-mechanism work from our
critical path, which was the larger half of the network build. It does not remove
the policy engine, the containment boundary, the certificate profile, or response
realism -- and it would have been a mistake to assume it did, because the one
thing our posture depends on most (fail closed) is the one thing FakeNet
structurally cannot do.
