"""
mitmproxy addon: record-and-drop (docs/network-posture.md).

Every HTTP request the guest sends over TLS is decrypted, written in full to
a JSON-lines log, and answered here with a 503. Nothing is forwarded:
mitmdump runs with connection_strategy=lazy, so no upstream connection is
opened unless a response is missing, and this addon always sets one.

A client that refuses our certificate (pinning, or a CA it does not trust)
never sends a request. Under TLS 1.2 that is a "tls_failed" record with the
SNI. Under TLS 1.3 the client rejects the certificate only after the
server's handshake is done, so it shows as a "tls_ok" with no "request"
after it on that SNI. Either pattern is how a pin shows up.

    mitmdump --mode reverse:https://drop.invalid --set connection_strategy=lazy \
        --set keep_host_header=true -s mitm_record_drop.py --set record_log=FILE
"""
import base64
import datetime
import json
import time

from mitmproxy import certs, ctx, http

# Lab guests run on a fixed RTC base, days or months behind the host, and
# mitmproxy dates every certificate from now - 2 days, which is in the guest's
# future: every chain fails as "not yet valid". Start validity 200 days back
# instead. Leaf lifetime is 397 days, inside Chromium's 398-day limit. The CA
# must be created with the same offset (make it with this addon loaded).
certs.CERT_VALIDITY_OFFSET = datetime.timedelta(days=-200)
certs.CERT_EXPIRY = datetime.timedelta(days=397)


def write(record):
    record["time"] = time.time()
    with open(ctx.options.record_log, "a") as f:
        f.write(json.dumps(record) + "\n")


def load(loader):
    loader.add_option("record_log", str, "record-drop.jsonl", "JSON-lines log of every flow")


def request(flow: http.HTTPFlow):
    sni = None
    if flow.client_conn.tls_established:
        sni = flow.client_conn.sni
    client = None
    if flow.client_conn.peername:
        client = flow.client_conn.peername[0]
    headers = []
    for k, v in flow.request.headers.items(multi=True):
        headers.append([k, v])
    write({
        "event": "request",
        "client": client,
        "sni": sni,
        "method": flow.request.method,
        "host_header": flow.request.host_header,
        "path": flow.request.path,
        "http_version": flow.request.http_version,
        "headers": headers,
        "body_b64": base64.b64encode(flow.request.raw_content or b"").decode(),
    })
    flow.response = http.Response.make(503, b"", {"Content-Type": "text/plain"})


def tls_failed_client(data):
    sni = None
    if data.context.client.sni:
        sni = data.context.client.sni
    write({
        "event": "tls_failed",
        "sni": sni,
        "error": str(data.conn.error),
    })


def tls_established_client(data):
    write({
        "event": "tls_ok",
        "sni": data.context.client.sni,
        "tls_version": data.conn.tls_version,
    })
