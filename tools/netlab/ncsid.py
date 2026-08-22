#!/usr/bin/env python3
"""
NCSI HTTP responder.

Windows decides whether it has internet by resolving dns.msftncsi.com and
expecting 131.107.255.255, then fetching
http://www.msftconnecttest.com/connecttest.txt and expecting exactly
'Microsoft Connect Test'. Failing either puts "No internet access" in the tray:
a tell every process on the box can read for free, produced by the OS itself,
requiring no cleverness from the target.

Bytes and headers are reproduced from the reference machine
(docs/reference/network-ground-truth.json), not from documentation. The earlier
harvest of this string was briefly wrong because the parser split a combined
header/body dump on CRLF and mangled the one value that has to match
byte-for-byte, so it is asserted here rather than trusted.

Usage: ncsid.py [--bind ADDR] [--port 80] [--log FILE]
"""
import argparse, socket, sys, threading, time
from datetime import datetime, timezone

BODY = b"Microsoft Connect Test"
assert len(BODY) == 22, "connecttest body must be exactly 22 bytes"

# Windows also probes these; answering only connecttest.txt leaves the rest 404
# and some probes treat that as captive-portal behaviour.
ROUTES = {
    "/connecttest.txt": (BODY, "text/plain"),
    "/ncsi.txt": (BODY, "text/plain"),
    "/redirect": (b"", "text/html"),
}


def http_date():
    return datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")


def handle(conn, addr, log):
    conn.settimeout(5)
    try:
        req = conn.recv(8192).decode("latin-1", "replace")
        if not req:
            return
        line = req.split("\r\n", 1)[0]
        parts = line.split()
        path = parts[1] if len(parts) > 1 else "/"
        host = ""
        for h in req.split("\r\n")[1:]:
            if h.lower().startswith("host:"):
                host = h.split(":", 1)[1].strip()

        body, ctype = ROUTES.get(path, (None, None))
        if body is None:
            resp = ("HTTP/1.1 404 Not Found\r\n"
                    f"Date: {http_date()}\r\n"
                    "Content-Length: 0\r\n"
                    "Connection: keep-alive\r\n\r\n").encode()
            log(f"{addr[0]} {line} host={host} -> 404")
        else:
            # Header set and order copied from the real server's response.
            # Cache-Control matters: Windows re-probes, and a response that is
            # cacheable forever changes the probe cadence in a visible way.
            resp = ("HTTP/1.1 200 OK\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Date: {http_date()}\r\n"
                    "Connection: keep-alive\r\n"
                    f"Content-Type: {ctype}\r\n"
                    "Cache-Control: max-age=30, must-revalidate\r\n"
                    "\r\n").encode() + body
            log(f"{addr[0]} {line} host={host} -> 200 {len(body)}b")
        conn.sendall(resp)
    except Exception as e:
        log(f"{addr[0]} error: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--log", default=None)
    args = ap.parse_args()

    logf = open(args.log, "a") if args.log else None

    def log(msg):
        line = f"{time.strftime('%H:%M:%S')} ncsi {msg}"
        print(line, flush=True)
        if logf:
            logf.write(line + "\n")
            logf.flush()

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((args.bind, args.port))
    s.listen(16)
    log(f"listening on {args.bind}:{args.port}")

    while True:
        try:
            conn, addr = s.accept()
        except KeyboardInterrupt:
            break
        threading.Thread(target=handle, args=(conn, addr, log), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
