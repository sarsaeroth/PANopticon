# netlab — the lab network

The guest sees a working internet. Nothing can leave.

```bash
tools/netlab/netlab.sh selftest                       # prove it
tools/netlab/netlab.sh exec -- ./harness/t1-qemu.sh --net lab --state ... 
```

## Containment is structural

Everything runs inside an unprivileged user+network namespace whose only
interface is loopback. There is no route out for a misconfigured responder to
find. `unshare -rn` needs no root, and maps the caller to root inside its own
namespace, which is what makes binding ports 53 and 80 possible.

This is the shape `docs/fakenet-evaluation.md` concluded containment has to
take. FakeNet-NG cannot deny at all — every path in its Linux diverter ends in
`nfqpkt.accept()`, and its blacklists forward to the real destination — so the
boundary must live outside the responder. Here it lives in the kernel.

`restrict=on` on QEMU's netdev is kept as well. It is redundant given the
namespace, and costs nothing, and means a mistake in namespace setup does not
quietly become egress.

## The guest's view

| address | what |
|---|---|
| `10.0.2.2` | gateway (SLIRP) |
| `10.0.2.3` | SLIRP's DNS proxy, which forwards to our responder because `/etc/resolv.conf` inside the namespace is bind-mounted to name `127.0.0.1` |
| `10.0.2.90` | HTTP responder, reached through a per-connection relay |

DNS could not be routed with `guestfwd`: it is TCP-only, and `dns=` reserves the
address it is given. Pointing SLIRP's own resolver at loopback is what works.

## Responders

`dnsd.py` and `ncsid.py` answer from measured behaviour, not documentation —
`docs/reference/network-ground-truth.json`, harvested from the reference
machine.

- `dns.msftncsi.com` → `131.107.255.255`, TTL 21
- `connecttest.txt` → exactly `Microsoft Connect Test`, 22 bytes, with the real
  server's header set including `Cache-Control: max-age=30, must-revalidate`
- unknown names → NXDOMAIN

Two details worth keeping:

**NXDOMAIN is slower than NOERROR.** Measured 52.6ms against 10–17ms. A
responder that answers hits and misses equally fast is distinguishable by timing
alone, with no parsing at all, and it is free to get right. Both are reproduced.

**A name that exists with no record of the asked-for type is NOERROR with no
answers, not NXDOMAIN.** Real resolvers distinguish "no such name" from "no such
record"; conflating them is a classic fake-resolver tell.
