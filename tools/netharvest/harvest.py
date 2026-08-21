#!/usr/bin/env python3
"""
Measure what a functional network looks like, so the simulated one can be built
against numbers instead of guesses.

docs/network-transparency.md enumerates the tells; this collects ground truth
for the rows that can be measured from the host. Rows needing Windows itself --
the stub resolver's behaviour, NCSI's exact request headers -- are marked
NEEDS-WINDOWS in the output rather than guessed at.

Deliberately low volume: a handful of queries and two TLS handshakes. This is a
reference capture, not a scan, and it stays away from any target's
infrastructure -- endpoint behaviour for a specific target comes from a
record-and-drop run, not from probing it here.
"""
import json, random, socket, ssl, string, struct, subprocess, sys, time

RESOLVER = None  # discovered from /etc/resolv.conf


def resolver_addr():
    for line in open("/etc/resolv.conf"):
        if line.startswith("nameserver"):
            return line.split()[1].strip()
    return "8.8.8.8"


def dns_query(name, qtype=1, server=None, timeout=4.0):
    """Minimal DNS/UDP client. Returns (rcode, [(name,type,ttl,rdata)], rtt_ms)."""
    server = server or RESOLVER
    tid = random.randrange(0, 65536)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    pkt = header + q + struct.pack(">HH", qtype, 1)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(4096)
    except socket.timeout:
        return ("TIMEOUT", [], None)
    finally:
        s.close()
    rtt = (time.perf_counter() - t0) * 1000.0

    rcode = data[3] & 0x0F
    rcode_s = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(rcode, str(rcode))
    qd, an = struct.unpack(">HH", data[4:8])

    def read_name(buf, off):
        parts = []
        while True:
            l = buf[off]
            if l == 0:
                off += 1
                break
            if l & 0xC0 == 0xC0:                      # compression pointer
                ptr = struct.unpack(">H", buf[off:off + 2])[0] & 0x3FFF
                parts.append(read_name(buf, ptr)[0])
                off += 2
                break
            parts.append(buf[off + 1:off + 1 + l].decode("latin1"))
            off += 1 + l
        return (".".join(p for p in parts if p), off)

    off = 12
    for _ in range(qd):
        _, off = read_name(data, off)
        off += 4

    answers = []
    for _ in range(an):
        rname, off = read_name(data, off)
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            val = socket.inet_ntoa(rdata)
        elif rtype in (5, 12):
            val = read_name(data, off)[0]
        else:
            val = rdata.hex()
        answers.append({"name": rname, "type": {1: "A", 5: "CNAME", 28: "AAAA"}.get(rtype, rtype),
                        "ttl": ttl, "data": val})
        off += rdlen
    return (rcode_s, answers, round(rtt, 2))


def tls_probe(host, port=443):
    """One handshake. Records what a real chain looks like for this host."""
    ctx = ssl.create_default_context()
    out = {"host": host}
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                out["handshake_ms"] = round((time.perf_counter() - t0) * 1000, 2)
                out["version"] = ss.version()
                out["cipher"] = ss.cipher()[0]
                out["alpn"] = ss.selected_alpn_protocol()
                c = ss.getpeercert()
                out["issuer"] = dict(x[0] for x in c.get("issuer", ()))
                out["subject"] = dict(x[0] for x in c.get("subject", ()))
                out["notBefore"] = c.get("notBefore")
                out["notAfter"] = c.get("notAfter")
                out["san_count"] = len([v for k, v in c.get("subjectAltName", ()) if k == "DNS"])
                out["ocsp"] = c.get("OCSP")
                out["caIssuers"] = c.get("caIssuers")
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def ping_stats(host, count=4):
    try:
        r = subprocess.run(["ping", "-c", str(count), "-W", "3", host],
                           capture_output=True, text=True, timeout=25)
        ttl = rtt = None
        for line in r.stdout.splitlines():
            if "ttl=" in line and ttl is None:
                ttl = int(line.split("ttl=")[1].split()[0])
            if "min/avg/max" in line:
                rtt = line.split("=")[-1].strip()
        return {"host": host, "ip_ttl": ttl, "rtt_min_avg_max_mdev": rtt}
    except Exception as e:
        return {"host": host, "error": str(e)}


def main():
    global RESOLVER
    RESOLVER = resolver_addr()
    rec = {"captured": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "resolver": RESOLVER, "notes": []}

    # --- NCSI: the values the OS checks against itself -------------------
    ncsi = {}
    rcode, ans, rtt = dns_query("dns.msftncsi.com")
    ncsi["dns.msftncsi.com"] = {"rcode": rcode, "answers": ans, "rtt_ms": rtt}
    try:
        t0 = time.perf_counter()
        # body and headers fetched separately: splitting a combined dump on a
        # CRLF blank line is fragile across curl versions and quietly mangles
        # the one string the responder has to reproduce byte for byte.
        body = subprocess.run(
            ["curl", "-s", "--max-time", "8",
             "http://www.msftconnecttest.com/connecttest.txt"],
            capture_output=True, text=True, timeout=15).stdout
        hdrs = subprocess.run(
            ["curl", "-s", "--max-time", "8", "-I",
             "http://www.msftconnecttest.com/connecttest.txt"],
            capture_output=True, text=True, timeout=15).stdout
        ncsi["connecttest"] = {
            "body": body,
            "body_repr": repr(body),
            "len": len(body),
            "exact_match": body == "Microsoft Connect Test",
            "headers": [h for h in hdrs.splitlines() if h.strip()],
            "ms": round((time.perf_counter() - t0) * 1000, 2)}
    except Exception as e:
        ncsi["connecttest"] = {"error": str(e)}
    rec["ncsi"] = ncsi

    # --- DNS shape: TTLs, CNAME chains, multiple A records ---------------
    rec["dns"] = {}
    for name in ["www.microsoft.com", "www.google.com", "outlook.office365.com",
                 "ocsp.digicert.com", "time.windows.com"]:
        rcode, ans, rtt = dns_query(name)
        rec["dns"][name] = {"rcode": rcode, "rtt_ms": rtt, "answers": ans,
                            "a_count": len([a for a in ans if a["type"] == "A"]),
                            "cname_count": len([a for a in ans if a["type"] == "CNAME"]),
                            "ttls": sorted({a["ttl"] for a in ans})}

    # --- NXDOMAIN: the oldest sandbox check ------------------------------
    junk = "".join(random.choice(string.ascii_lowercase) for _ in range(20)) + ".com"
    rcode, ans, rtt = dns_query(junk)
    rec["nxdomain"] = {"queried": junk, "rcode": rcode, "answers": ans, "rtt_ms": rtt,
                       "correct": rcode == "NXDOMAIN"}

    # --- resolver latency spread -----------------------------------------
    lat = []
    for _ in range(8):
        _, _, r = dns_query("www.microsoft.com")
        if r is not None:
            lat.append(r)
        time.sleep(0.15)
    rec["resolver_latency_ms"] = {"samples": lat,
                                  "min": min(lat) if lat else None,
                                  "max": max(lat) if lat else None}

    # --- TLS: what a real chain looks like --------------------------------
    rec["tls"] = [tls_probe(h) for h in ["www.microsoft.com", "www.google.com"]]

    # --- RTT / IP TTL spread ----------------------------------------------
    rec["paths"] = [ping_stats(h) for h in ["www.microsoft.com", "www.google.com", "1.1.1.1"]]

    rec["notes"] = [
        "NEEDS-WINDOWS: Windows stub resolver caching and negative-cache behaviour.",
        "NEEDS-WINDOWS: exact NCSI request headers and User-Agent as Windows sends them.",
        "NEEDS-WINDOWS: certificate chain as the Windows CryptoAPI validates it (root store, CT).",
        "Measured through the WSL resolver, so TTLs are upstream values minus cache age; "
        "the shape (variance, CNAME chains, multi-A) is representative, absolute TTLs are not.",
        "Target-specific endpoints deliberately not probed; those come from a record-and-drop run.",
    ]
    json.dump(rec, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
