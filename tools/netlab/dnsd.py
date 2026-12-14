#!/usr/bin/env python3
"""
DNS responder for the lab, built against measured behaviour.

FakeNet-NG answers every name with one address (192.0.2.123, a documentation
prefix) and a fixed TTL. That is uniform in a way real DNS is not, and
docs/reference/network-ground-truth.md measured how it is not: A-counts 1-8,
CNAME chains up to 4 deep, TTLs from 2 to 9024s, NOERROR round trips of
10-17ms and NXDOMAIN at ~52ms.

The last of those matters more than it looks. A responder that answers hits and
misses equally fast is distinguishable from a real resolver by timing alone,
without any parsing -- and it is free to get right.

No third-party DNS library is used: dnslib and dnspython are not installed here
and the wire format for the record types we serve is small enough to write.

Usage:
    dnsd.py [--bind ADDR] [--port 53] [--zone FILE] [--log FILE]

The zone file is JSON:
    {"name": {"a": ["1.2.3.4"], "ttl": 30},
     "other": {"cname": "target.example", "ttl": 300}}
"*.example.com" matches any name below example.com and "*" any name at all.
Anything not listed gets NXDOMAIN, which is the correct default for a lab that
fails closed.
"""
import argparse, heapq, json, os, random, select, socket, struct, sys, time

# Measured on the reference machine; see docs/reference/network-ground-truth.json.
NOERROR_LATENCY_MS = (10.4, 17.0)
NXDOMAIN_LATENCY_MS = (45.0, 60.0)

QTYPE_A, QTYPE_NS, QTYPE_CNAME, QTYPE_AAAA, QTYPE_TXT = 1, 2, 5, 28, 16
RCODE_NOERROR, RCODE_NXDOMAIN = 0, 3

# A compression pointer may only point backwards, so a name can follow at most
# as many pointers as there are earlier label starts; 32 is far more than any
# real query uses and ends a pointer loop in a hostile one.
MAX_POINTERS = 32
MAX_NAME = 255


def decode_name(buf, off):
    """Decode a (possibly compressed) DNS name. Returns (name, next_offset)."""
    labels = []
    jumped = False
    orig = off
    pointers = 0
    length = 0
    while True:
        if off >= len(buf):
            raise ValueError("truncated name")
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:                       # pointer
            if off + 2 > len(buf):
                raise ValueError("truncated pointer")
            ptr = struct.unpack_from("!H", buf, off)[0] & 0x3FFF
            if ptr >= off:
                raise ValueError("forward or self compression pointer")
            pointers += 1
            if pointers > MAX_POINTERS:
                raise ValueError("too many compression pointers")
            if not jumped:
                orig = off + 2
            jumped = True
            off = ptr
            continue
        if ln & 0xC0:
            raise ValueError("reserved label type")
        off += 1
        if off + ln > len(buf):
            raise ValueError("truncated label")
        length += ln + 1
        if length > MAX_NAME:
            raise ValueError("name too long")
        labels.append(buf[off:off + ln].decode("ascii", "replace"))
        off += ln
    if jumped:
        return ".".join(labels), orig
    return ".".join(labels), off


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def build_response(query, zone, log):
    if len(query) < 12:
        return None, None
    tid, flags, qdcount = struct.unpack_from("!HHH", query, 0)
    if qdcount < 1:
        return None, None
    qname, off = decode_name(query, 12)
    qtype, qclass = struct.unpack_from("!HH", query, off)
    question = query[12:off + 4]

    key = qname.lower().rstrip(".")
    entry = zone.get(key)
    # Wildcards: "*.example.com" answers any name below example.com (most
    # specific suffix wins), and "*" answers every name not otherwise listed.
    labels = key.split(".")
    for i in range(1, len(labels)):
        if entry is not None:
            break
        entry = zone.get("*." + ".".join(labels[i:]))
    if entry is None:
        entry = zone.get("*")
    answers, rcode = b"", RCODE_NXDOMAIN
    ancount = 0

    if entry is not None:
        rcode = RCODE_NOERROR
        ttl = int(entry.get("ttl", 60))
        if qtype == QTYPE_A and entry.get("a"):
            for addr in entry["a"]:
                answers += (b"\xc0\x0c" + struct.pack("!HHIH", QTYPE_A, 1, ttl, 4)
                            + socket.inet_aton(addr))
                ancount += 1
        elif entry.get("cname"):
            # The CNAME answers any type the name has no record of; a CNAME
            # query for a name without one falls through to NOERROR, no answers.
            target = encode_name(entry["cname"])
            answers += b"\xc0\x0c" + struct.pack("!HHIH", QTYPE_CNAME, 1, ttl,
                                                 len(target)) + target
            ancount += 1
        elif qtype == QTYPE_TXT and entry.get("txt"):
            for t in entry["txt"]:
                b = t.encode()
                answers += (b"\xc0\x0c" + struct.pack("!HHIH", QTYPE_TXT, 1, ttl,
                                                      len(b) + 1)
                            + bytes([len(b)]) + b)
                ancount += 1
        # A name that exists but has no record of the asked-for type is NOERROR
        # with no answers, not NXDOMAIN. Getting this wrong is a classic
        # fake-resolver tell: real servers distinguish "no such name" from
        # "no such record".

    resp_flags = 0x8180 | rcode                     # QR, RD, RA
    header = struct.pack("!HHHHHH", tid, resp_flags, 1, ancount, 0, 0)
    log(f"{key} type={qtype} -> {'NOERROR' if rcode == 0 else 'NXDOMAIN'} "
        f"({ancount} answers)")
    return header + question + answers, rcode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--zone", default=os.path.join(os.path.dirname(__file__), "zone.json"))
    ap.add_argument("--log", default=None)
    ap.add_argument("--no-latency", action="store_true",
                    help="answer immediately; only for tests that time the harness itself")
    args = ap.parse_args()

    zone = json.load(open(args.zone)) if os.path.exists(args.zone) else {}
    logf = open(args.log, "a") if args.log else None

    def log(msg):
        line = f"{time.strftime('%H:%M:%S')} dns  {msg}"
        print(line, flush=True)
        if logf:
            logf.write(line + "\n")
            logf.flush()

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((args.bind, args.port))
    log(f"listening on {args.bind}:{args.port}, {len(zone)} names")

    # Answers wait in a queue ordered by when they are due, so each query gets
    # its own latency. Sleeping in this loop instead serialised them: a burst
    # of queries came back spaced by the sum of the delays, which no real
    # resolver does.
    due = []                                         # heap of (time, seq, resp, peer)
    seq = 0
    while True:
        timeout = None
        if due:
            timeout = max(0.0, due[0][0] - time.monotonic())
        try:
            readable, _, _ = select.select([s], [], [], timeout)
        except KeyboardInterrupt:
            break
        if readable:
            data, peer = s.recvfrom(4096)
            try:
                resp, rcode = build_response(data, zone, log)
            except Exception as e:                   # malformed query
                log(f"malformed query from {peer}: {e}")
                resp = None
            if resp is not None:
                delay = 0.0
                if not args.no_latency:
                    lo, hi = NXDOMAIN_LATENCY_MS
                    if rcode == RCODE_NOERROR:
                        lo, hi = NOERROR_LATENCY_MS
                    delay = random.uniform(lo, hi) / 1000.0
                heapq.heappush(due, (time.monotonic() + delay, seq, resp, peer))
                seq += 1
        now = time.monotonic()
        while due and due[0][0] <= now:
            _, _, resp, peer = heapq.heappop(due)
            s.sendto(resp, peer)


if __name__ == "__main__":
    sys.exit(main())
