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
import argparse, os, re, socket, sys, threading, time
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

# Where PUT /upload/<name> lands. This is the guest's way to hand files back:
# there is no guest-additions channel, no shared folder, and the serial port is
# too slow for anything but text. The lab network already exists and already
# goes nowhere, so it is the natural path.
# Largest upload accepted; the body is held in memory before it is written.
MAX_UPLOAD = int(os.environ.get("NETLAB_MAX_UPLOAD", str(256 * 1024 * 1024)))

UPLOAD_DIR = os.environ.get("NETLAB_UPLOAD_DIR",
                            os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"))


def http_date():
    return datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")


def read_headers(conn, first):
    """Read until the end of headers, returning (text, leftover_body_bytes)."""
    buf = first
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(8192)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head.decode("latin-1", "replace"), rest


def handle_upload(conn, addr, path, head, body, log):
    """PUT /upload/<name> -- store the body under UPLOAD_DIR."""
    raw = path[len("/upload/"):]
    # Reject rather than sanitise. basename() alone contains traversal -- it
    # did, in testing -- but it does so by silently writing to a different name
    # than the one requested, and answering 200 to a request that was not
    # honoured is worse than refusing it. This writes to the host filesystem,
    # so the failure mode should be loud.
    name = raw
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name) or name in (".", ".."):
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        log(f"{addr[0]} upload rejected bad name {name!r}")
        return
    # Every failure answers with an error and writes nothing: a 200 for a body
    # that was not stored whole is the failure mode this endpoint must not have.
    length = None
    chunked = False
    for h in head.split("\r\n")[1:]:
        lower = h.lower()
        if lower.startswith("content-length:"):
            try:
                length = int(h.split(":", 1)[1].strip())
            except ValueError:
                length = -1
        if lower.startswith("transfer-encoding:") and "chunked" in lower:
            chunked = True
    if chunked:
        conn.sendall(b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\n\r\n")
        log(f"{addr[0]} upload {name} rejected: chunked body, send Content-Length")
        return
    if length is None or length < 0:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        log(f"{addr[0]} upload {name} rejected: missing or bad Content-Length")
        return
    if length > MAX_UPLOAD:
        conn.sendall(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
        log(f"{addr[0]} upload {name} rejected: {length}b > {MAX_UPLOAD}b")
        return
    while len(body) < length:
        chunk = conn.recv(min(65536, length - len(body)))
        if not chunk:
            break
        body += chunk
    if len(body) < length:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        log(f"{addr[0]} upload {name} rejected: body ended at {len(body)} of {length}b")
        return
    body = body[:length]
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    dest = os.path.join(UPLOAD_DIR, name)
    with open(dest, "wb") as fh:
        fh.write(body)
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    log(f"{addr[0]} upload {name} {len(body)}b -> {dest}")


def handle(conn, addr, log):
    conn.settimeout(15)
    try:
        first = conn.recv(8192)
        if not first:
            return
        head, body = read_headers(conn, first)
        req = head
        line = req.split("\r\n", 1)[0]
        parts = line.split()
        path = parts[1] if len(parts) > 1 else "/"
        host = ""
        for h in req.split("\r\n")[1:]:
            if h.lower().startswith("host:"):
                host = h.split(":", 1)[1].strip()

        if path.startswith("/upload/"):
            handle_upload(conn, addr, path, head, body, log)
            return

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
