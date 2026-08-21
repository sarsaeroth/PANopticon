---
tags: [internals, operational, security, isolation, riot-account]
status: RESOLVED 2026-08-21
---

> **Resolved 2026-08-21.** The posture is decided and recorded in
> `docs/network-posture.md`: the lab is neither airgapped nor connected — we
> *are* the network. Traffic terminates at infrastructure we control, is
> decrypted and logged, and is dropped by default, forwarded upstream only for
> destinations chosen explicitly per run. The throwaway-account and
> egress-blocked rules below are superseded by that document; read it first.


# Operational isolation — Vanguard runtime safety

> **Migration note (2026-05-14):** This page was carried over from
> `~/cerg/vanguard/`. The user has indicated that the **isolation posture is
> being revised** for the panopticon framework — do NOT assume the constraints
> below still apply unchanged. Treat this page as historical reference until
> the new posture is defined.

The (prior) plan for running Riot Vanguard during devirt R&D without
false-positive blowback on a real Riot account or unintended telemetry leakage.

**Prior core rule:** never run Vanguard against the user's real account or
unisolated network; tier by what the research actually requires.

## Tiered isolation plan

| Tier | Use case | Network | Account | Risk |
|------|----------|---------|---------|------|
| **T1** | Unpack only (eversinc33 method): cold-boot, trigger DriverEntry, dump, destroy VM. | None — VM has no NIC, or egress fully blocked at hypervisor. | None needed (Vanguard never reaches login). | Negligible |
| **T2** | Static-runtime observation: Vanguard runs, we observe handler invocation, record once for replay. | Strict block at iptables/host firewall; DNS sinkhole for `*.riotgames.com`. | Throwaway account if needed; many T2 use cases work without login at all. | Low |
| **T3** | Live-play observation: Vanguard running while a Riot game runs. | Account-isolated, may need MITM proxy with cert-pin bypass. Heavy infrastructure. | Throwaway account, mandatory. | Real |

**Default to T1.** Most devirt work fits in T1. T2 only when trace-based
validation requires live runtime. T3 is research overreach for our scope.

## T1 setup (cold-boot unpack only)

The cleanest configuration:
- Windows VM with **no NIC at all** (remove from VM config, or disconnect at
  hypervisor layer)
- vgk.sys registered as boot driver, Vanguard userland *not* installed
- WinDbg attached over named pipe (no network needed for kernel debug)
- Boot, hit DriverEntry breakpoint, dump, snapshot/destroy VM

Vanguard's userland phone-home only happens once `vgc.exe` is running and asks
for a backend handshake. With T1 we never get there.

## T2 setup (live runtime, network blocked)

Required when Phase B / C of the devirt R&D ((panda-as-devirt-substrate — page dropped, framework TBD))
needs Vanguard to be in steady state for trace recording.

### Network — host firewall (Linux host running QEMU/PANDA)

```bash
# Define the bridge the VM is attached to (adjust as needed)
VG_BRIDGE=virbr-vanguard

# Allow host-only / link-local; block all internet egress from VM
iptables -A FORWARD -i $VG_BRIDGE -d 192.168.0.0/16 -j ACCEPT
iptables -A FORWARD -i $VG_BRIDGE -d 10.0.0.0/8     -j ACCEPT
iptables -A FORWARD -i $VG_BRIDGE -d 169.254.0.0/16 -j ACCEPT
iptables -A FORWARD -i $VG_BRIDGE -j LOG --log-prefix "VG-EGRESS-DROP: "
iptables -A FORWARD -i $VG_BRIDGE -j REJECT

# Equivalent for IPv6 — disable it on the VM bridge if not needed
ip6tables -A FORWARD -i $VG_BRIDGE -j REJECT
```

The `LOG` rule above gives us a record of every host Vanguard tried to reach.
That log is itself research data — telemetry endpoint enumeration.

### Network — DNS sinkhole

Inside the VM (or on the VM-facing DNS resolver):

```
# /etc/dnsmasq.d/vanguard-sinkhole.conf (if dnsmasq running for the VM)
address=/riotgames.com/127.0.0.1
address=/riotcdn.net/127.0.0.1
address=/akamaihd.net/127.0.0.1
address=/akamaized.net/127.0.0.1
```

(Riot's CDN is on Akamai; partial sinkhole risk if you also need legitimate
Akamai traffic for unrelated reasons — set this on the Vanguard VM's resolver
only, not the host.)

Vanguard may behave differently when backends are unreachable: refuse to load,
loop on retry, or fail open. **Each behavior is data**, not a problem.

### Account

If T2 work needs Vanguard past login (rare), throwaway Riot account:
- Throwaway email (proton/protonmail or `+vanguard-research` aliases on a
  research-only inbox)
- Throwaway phone number (Google Voice / Twilio / prepaid SIM, ~$10) — Riot
  requires phone verification on new accounts
- **Set up the account from a network that won't link it to the user's real IP**
  — TOR or commercial VPN at account creation; thereafter the account is
  research-only

If T2 work doesn't need login (e.g., Vanguard's driver-side behavior is
observable without `vgc.exe` reaching the backend), don't make an account at all.

## T3 — out of scope, intentionally

Live gameplay observation requires the throwaway account playing real Valorant
matches. Risks: ban (account+hardware fingerprint), Valorant detecting research
tooling, false-positive ban propagating to identity-linked accounts.

If a future research question genuinely requires T3, plan it as a separate
sub-project with explicit risk budget and dedicated hardware.

## Account-creation hygiene checklist (when needed)

- [ ] Throwaway email (proton or research alias)
- [ ] Throwaway phone number (Google Voice / Twilio / prepaid SIM)
- [ ] Account creation over commercial VPN or TOR (NEVER from user's real IP)
- [ ] Recovery info uses only the throwaway email/phone (never real)
- [ ] Account is not linked to any payment method or KYC-bearing service
- [ ] Documented in `~/panopticon/vanguard/vault/sessions/account-setup.md` with date,
      VPN/IP at creation, throwaway credentials (or pointer to where they're
      stored — not committed to vault)

## Hardware fingerprint considerations

Vanguard's anti-cheat fingerprints hardware (CPU serial, motherboard ID,
disk serials). For T2/T3, ideally:
- VMs only, never the user's primary machine
- Different VM hardware UUIDs per research session (reset between sessions)
- Don't move Vanguard installs from VM to bare metal (the latter binds
  fingerprint to real hardware)

## What to do if/when something goes sideways

If Vanguard / Riot account misbehaves during research:
1. **Immediately stop** — don't try to fix in place; isolate and analyze
2. **Document** what happened in `~/panopticon/vanguard/vault/sessions/incident-<date>.md`
3. **Don't escalate** to support tickets / appeals — those create paperwork
   that links research activity to the user's identity
4. Move work to a fresh throwaway-account / fresh-VM combination

## Related

- Memory: `feedback_account_isolation.md` — the standing rule
- (panda-as-devirt-substrate — page dropped, framework TBD) — what T2/T3 supports
- [[unpacking-vmprotected-driver]] — what T1 supports
