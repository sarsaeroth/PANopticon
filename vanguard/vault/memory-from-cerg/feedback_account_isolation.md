---
name: Account and network isolation for Vanguard runtime
description: Never run Vanguard against the user's real Riot account or unisolated network; tiered isolation plan documented in vault. NOTE 2026-05-14 — under revision for ~/panopticon/vanguard.
type: feedback
originSessionId: 138ba788-3462-4095-8cc8-63a9d1918edd
---

> **2026-05-14 — Posture under revision for `~/panopticon/vanguard/`.** The user
> has explicitly stated the isolation posture is *different this time* for the
> new (custom) framework tree. Do NOT silently apply the constraints below to
> work in `~/panopticon/`. Surface the question — "what's the posture for this
> tree?" — before recommending any live-Vanguard action there. The constraints
> below remain the working assumption for `~/cerg/vanguard/` work until told
> otherwise.

When proposing or executing any plan that involves running Riot Vanguard (vgk.sys
loaded, vgc.exe running) — on bare metal, in a VM, or under PANDA — assume the
following constraints unless the user explicitly waives them:

- **Throwaway Riot account only.** Never use the user's real gaming account.
  Setup cost: throwaway email + throwaway phone (Google Voice / Twilio / prepaid
  SIM, ~$10) — must be done before first boot of Vanguard against real network.
- **Network egress blocked from the Vanguard runtime environment** — iptables on
  the host blocking all outbound from the VM's bridge except host-only / loopback;
  DNS sinkhole on `*.riotgames.com → 127.0.0.1`. Vanguard may refuse to operate
  without backend connectivity; that itself is data, not a problem.
- **Default to Tier 1 (cold-boot unpack-only, no network) wherever possible.**
  Most devirt work doesn't need Vanguard live — the eversinc33 unpacking method
  triggers DriverEntry, dumps the image, then VM is destroyed. Vanguard barely
  has time to phone home. Account/telemetry exposure ~zero.
- Tier 2 (live runtime observation, network blocked) only when trace-based devirt
  validation requires it.
- Tier 3 (live with real Riot game running) is research overreach — out of scope.

**Why:** Vanguard uploads telemetry continuously and Riot has banned/suspended
accounts on RE-behavioral signals. False-positive blowback on the user's real
account is the failure mode to prevent. The user explicitly raised this concern.

**How to apply:** When the conversation moves toward running Vanguard, surface
the isolation requirement before recommending the action. If the user is about to
boot Vanguard, confirm the account + network posture is in place. The full plan
lives in `~/cerg/vanguard/vault/internals/operational-isolation.md`.
