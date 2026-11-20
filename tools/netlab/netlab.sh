#!/usr/bin/env bash
# Lab network: the guest sees a working internet, and nothing can leave.
#
#   netlab.sh exec -- <command...>   run a command inside the lab network
#   netlab.sh selftest               prove containment and the responders
#
# Containment is structural. Everything runs inside an unprivileged
# user+network namespace whose only interface is loopback, so there is no route
# out for a misconfigured responder to use. This is what
# docs/fakenet-evaluation.md concluded containment must look like: FakeNet-NG
# cannot deny at all -- every path in its Linux diverter ends in
# nfqpkt.accept() and its blacklists forward to the real destination -- so the
# boundary has to live outside the responder.
#
# Each run gets its own PID namespace too (--pid --fork --kill-child): the
# payload is PID 1 there, so when it exits, or unshare is killed, the
# responders die with it instead of outliving the VM. unshare forwards
# SIGTERM/SIGINT to the payload, so `timeout` still stops QEMU cleanly.
#
# No root is required. `unshare -rn` maps the caller to root inside its own
# user namespace, which is enough to bring up loopback and bind ports 53 and
# 80; neither is possible on the host without privilege.
#
# The guest's view:
#   10.0.2.2    gateway (SLIRP)
#   10.0.2.3    SLIRP's DNS proxy, which forwards to our responder because
#               /etc/resolv.conf inside the namespace is bind-mounted to name
#               127.0.0.1. guestfwd cannot be used for this: it is TCP-only.
#   10.0.2.90   our HTTP responder, reached by a per-connection relay
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RUN="${NETLAB_RUN:-$HERE/run}"
mkdir -p "$RUN"

netdev_args() {
  local mac="${MAC_ADDR:-52:54:00:12:34:56}"
  # NO restrict=on.
  #
  # It was here as belt-and-braces and it broke the guest: with restrict=on
  # SLIRP stops handing out a default gateway and an IPv4 resolver, so Windows
  # came up with 10.0.2.15, an empty IPv4DefaultGateway and only SLIRP's IPv6
  # DNS (fec0:0:0:ffff::1-3). NCSI then failed and the tray read "No internet
  # access" -- exactly the tell this whole exercise exists to remove.
  #
  # Containment does not depend on it. The namespace has loopback and nothing
  # else, so there is no route out whatever SLIRP does; netlab.sh selftest
  # proves that directly. Belt-and-braces is only worth having when the braces
  # do not cut off circulation.
  local fwd="guestfwd=tcp:10.0.2.90:80-cmd:nc 127.0.0.1 80"
  # NETLAB_TLS=record-drop: 10.0.2.90:443 goes to mitmdump (started below),
  # which decrypts, logs and answers every request itself.
  if [[ "${NETLAB_TLS:-}" == record-drop ]]; then
    fwd="$fwd,guestfwd=tcp:10.0.2.90:443-cmd:nc 127.0.0.1 8443"
  fi
  echo "-netdev"
  echo "user,id=labnet,net=10.0.2.0/24,host=10.0.2.2,$fwd"
  echo "-device"
  echo "e1000,netdev=labnet,mac=$mac"
  # NETLAB_PCAP=FILE: every frame the guest sends or receives, at the netdev,
  # so connections to addresses with no responder (dropped by SLIRP, which has
  # no route out of the namespace) are still visible.
  if [[ -n "${NETLAB_PCAP:-}" ]]; then
    echo "-object"
    echo "filter-dump,id=labdump,netdev=labnet,file=$NETLAB_PCAP"
  fi
}

# `args` is answered before anything else: it is called from inside the
# namespace by the harness, where the inside-branch below would otherwise try
# to exec it as a command.
if [[ "${1:-}" == "args" ]]; then
  netdev_args
  exit 0
fi

# ---------------------------------------------------------------------------
# Inside the namespace
# ---------------------------------------------------------------------------
if [[ "${NETLAB_INSIDE:-0}" == 1 ]]; then
  ip link set lo up

  # SLIRP reads the host resolver config at startup and proxies guest DNS to
  # it. Pointing it at loopback is what routes the guest's DNS into our
  # responder without needing guestfwd.
  printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:2\n' > "$RUN/resolv.conf"
  mount --bind "$RUN/resolv.conf" /etc/resolv.conf

  python3 "$HERE/dnsd.py"  --bind 127.0.0.1 --port 53 \
      --zone "${NETLAB_ZONE:-$HERE/zone.json}" --log "$RUN/dns.log"  >>"$RUN/dns.out"  2>&1 &
  python3 "$HERE/ncsid.py" --bind 127.0.0.1 --port 80 \
      --log "$RUN/http.log" >>"$RUN/http.out" 2>&1 &
  # Record-and-drop TLS (docs/network-posture.md): decrypt with the lab CA,
  # log every request to $RUN/record-drop.jsonl, answer 503, forward nothing.
  # The guest must trust $MITM_CONF/mitmproxy-ca-cert.cer.
  if [[ "${NETLAB_TLS:-}" == record-drop ]]; then
    MITMDUMP="${MITMDUMP:-$HERE/../../harness/state/mitm-venv/bin/mitmdump}"
    MITM_CONF="${MITM_CONF:-$HERE/../../harness/state/mitm-conf}"
    "$MITMDUMP" --set confdir="$MITM_CONF" --listen-host 127.0.0.1 --listen-port 8443 \
        --mode reverse:https://drop.invalid --set connection_strategy=lazy \
        --set keep_host_header=true -s "$HERE/mitm_record_drop.py" \
        --set record_log="$RUN/record-drop.jsonl" >>"$RUN/mitm.out" 2>&1 &
  fi
  # No EXIT trap: the exec below replaces this shell, so a trap would never
  # run. The daemons are reaped instead by the PID namespace set up outside:
  # when the payload (PID 1 there) exits, the kernel kills everything left.
  # Let the listeners bind before anything depends on them.
  for _ in $(seq 1 50); do
    ss -lntu 2>/dev/null | grep -q ':53 ' && break
    sleep 0.1
  done
  exec "$@"
fi

# ---------------------------------------------------------------------------
# Outside: re-enter under unshare
# ---------------------------------------------------------------------------
case "${1:-}" in
  exec)
    shift
    [[ "${1:-}" == "--" ]] && shift
    NETLAB_INSIDE=1 NETLAB_RUN="$RUN" exec unshare -rnm --pid --fork --kill-child -- "$0" "$@"
    ;;
  selftest)
    NETLAB_INSIDE=1 NETLAB_RUN="$RUN" exec unshare -rnm --pid --fork --kill-child -- "$0" bash "$HERE/selftest.sh"
    ;;
  *)
    sed -n '2,29p' "$0" | sed 's/^# \?//'
    exit 2
    ;;
esac
