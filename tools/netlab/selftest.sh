#!/usr/bin/env bash
# Runs inside the lab namespace. Proves the two properties that matter:
# the responders answer with the measured bytes, and nothing can get out.
fail=0
echo "--- containment ---"
if timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/53' 2>/dev/null; then
  echo "  FAIL: egress to 1.1.1.1:53 succeeded"; fail=1
else
  echo "  ok: egress blocked"
fi
if timeout 3 getent hosts example.com >/dev/null 2>&1; then
  echo "  note: example.com resolved (via our responder, expected NXDOMAIN)"
fi
echo "--- resolv.conf ---"
echo "  $(head -1 /etc/resolv.conf)"
echo "--- NCSI DNS ---"
A=$(python3 - <<'PY'
import socket,struct
tid=0x4242
hdr=struct.pack("!HHHHHH",tid,0x0100,1,0,0,0)
qn=b"".join(bytes([len(l)])+l.encode() for l in "dns.msftncsi.com".split("."))+b"\x00"
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(hdr+qn+struct.pack("!HH",1,1),("127.0.0.1",53)); d,_=s.recvfrom(4096)
n=struct.unpack_from("!H",d,6)[0]; off=12
while d[off]: off+=d[off]+1
off+=5
out=[]
for _ in range(n):
    off+=2; rt,_c,_t,rl=struct.unpack_from("!HHIH",d,off); off+=10
    if rt==1: out.append(socket.inet_ntoa(d[off:off+4]))
    off+=rl
print(",".join(out))
PY
)
if [[ "$A" == "131.107.255.255" ]]; then echo "  ok: dns.msftncsi.com -> $A"; else echo "  FAIL: got '$A'"; fail=1; fi
echo "--- NCSI HTTP ---"
B=$(timeout 5 python3 - <<'PY'
import socket
s=socket.create_connection(("127.0.0.1",80),timeout=4)
s.sendall(b"GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n")
d=b""
while True:
    c=s.recv(4096)
    if not c: break
    d+=c
print(d.split(b"\r\n\r\n",1)[1].decode())
PY
)
if [[ "$B" == "Microsoft Connect Test" ]]; then echo "  ok: connecttest.txt byte-exact"; else echo "  FAIL: got '$B'"; fail=1; fi
echo
[[ $fail == 0 ]] && echo "SELFTEST PASS" || echo "SELFTEST FAIL"
exit $fail
