---
date: 2026-08-21
status: decided
resolves: pan-sa6 (isolation posture, REVISIT-PENDING since the May migration)
---

# Network posture: we are the network

## The decision

The lab is not airgapped and is not connected. Every packet the guest emits
terminates at infrastructure we control, where it is decrypted, logged, and then
**dropped by default** — forwarded to the real internet only for destinations we
have explicitly chosen, per run.

This supersedes the current posture, which is "no NIC at all". That was a
*structural* guarantee — the guest could not phone home because no path existed.
What replaces it is a *policy* guarantee, which is strictly weaker, and the rest
of this document is mostly about not pretending otherwise.

## Why the change

Two things force it:

1. **Targets that will not run without a server.** `vgc.exe` is very likely one.
   A driver that refuses to initialise offline cannot be observed initialising.
2. **Telemetry is evidence.** What a driver reports, when, and about what, is
   one of the more interesting things it does — and it is invisible if the
   traffic never happens.

## Three dispositions

Every flow gets exactly one, chosen by rule and logged either way:

| disposition | what happens | for |
|---|---|---|
| **simulate** (default) | answered by a local service; nothing leaves the host | the common case — DNS, update checks, anything we can fake |
| **record-and-drop** | fully decrypted and logged, then discarded | telemetry we want to read but must not deliver |
| **allow-and-record** | decrypted, logged, forwarded upstream | the deliberate exception, per destination, per run |

Default is **simulate**. Absence of a rule is never "allow"; egress fails closed.

## Determinism, and a property worth having

Network input is already a journalled nondeterministic input class —
`replay/replay-net.c` exists in both QEMU and PANDA — so recorded traffic
becomes part of the recording, exactly as TPM responses do after `0001`.

The consequence is useful: **one live run with `allow-and-record`, replayed
forever offline.** The replay reproduces the guest's view of the network with no
proxy running and no upstream contact. So the risky configuration is needed once
per question, not once per analysis, and every subsequent pass over that
execution is inert.

## The risk this does not solve: certificate pinning

Terminating TLS requires the guest to trust our CA. Anti-cheat and EDR software
pins certificates precisely to prevent this, and Vanguard is a plausible pinner.
If it pins, we see a failed handshake and nothing else.

Defeating a pin means patching the check in the target, which means reversing
it — which is what this platform is for. So the dependency is circular and
should be stated rather than discovered: **traffic analysis of a pinning target
is gated on the static/dynamic analysis capability, not on the network layer.**
Build the network layer anyway; it is unconditionally useful for the
non-pinning majority and for seeing *that* a pin exists.

## Identity

No real machine identity exists inside the lab. `machine.cfg`'s `machine_id` is
generated per install; the analyst's own must never be copied in. Not because it
is opaque — it is 16 base64 bytes — but because under an anti-cheat, a
misconfigured rule that lets a real identity reach the vendor lands the
consequence on a real account rather than on the lab. The same reasoning covers
hostnames, volume serials, and any credential.

**Stated plainly once:** `allow-and-record` to a live anti-cheat vendor is the
configuration that gets accounts and machines banned. It is a deliberate act,
per run, not a default and not a convenience.

## Where it sits

Our build has `user` (SLIRP), `tap`, `socket`, `stream`, `dgram` and `passt`
netdevs available, and the harness currently configures none.

- `-netdev user,restrict=on` gives a fail-closed default with no host
  privileges, and is the right starting point: `restrict=on` means the guest
  cannot reach anything the configuration does not name.
- `-netdev socket`/`stream` points the guest NIC at a userspace process, which
  is the natural shape for a fakenet-style responder.
- `tap` into a namespace is the heavyweight option, for when we need real
  routing and a real proxy stack.

Start at `restrict=on` and add a responder behind `socket`; move to `tap` only
if something needs it. Whichever is used, the journalling happens at the QEMU
netdev layer, so replay is unaffected by the choice.

## What still has to be decided

- Which TLS interception stack (mitmproxy is the obvious candidate) and how the
  CA is injected into the guest image.
- Rule syntax and where rules live, so a run's network policy is recorded
  alongside its trace and a replay can be attributed to the policy that produced
  it.
- Whether `simulate` uses an existing responder (INetSim, FakeNet-NG) or
  something purpose-built for the protocols our targets actually use.
