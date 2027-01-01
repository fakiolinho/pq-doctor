#!/usr/bin/env bash
# Run INSIDE a Debian 13 / OpenSSL 3.5 container with the repository mounted
# at /src and the tagged Linux binary at /src/dist/lab-release/pq-lab-linux-x86_64.
# Regenerates every file under lab/examples/handshake and lab/examples/responses
# from the same environment as production (Debian 13, OpenSSL 3.5, x86_64,
# tagged build).
set -euo pipefail

ROOT=/src
BIN=/src/dist/lab-release/pq-lab-linux-x86_64
OPENSSL=/usr/bin/openssl
OUT="$ROOT/lab/examples"
CA="$ROOT/lab/.dev/ca"
PORT=8443

if [ ! -x "$BIN" ]; then echo "missing $BIN" >&2; exit 1; fi
mkdir -p "$OUT/handshake" "$OUT/responses"
rm -f "$OUT/handshake/"* "$OUT/responses/"*

OPENSSL_BIN="$OPENSSL" bash "$ROOT/lab/testca/dev-ca.sh" >/dev/null

# Serve the committed production test roots while keeping dev certificates.
CONFIG="$ROOT/lab/.dev/config.toml"
sed -i 's|^listen = .*|listen = "0.0.0.0:8443"|' "$CONFIG"
# Rewrite roots_dir to committed production roots (not dev state copy).
sed -i "s|^roots_dir = .*|roots_dir = \"/src/lab/testca/roots\"|" "$CONFIG"

"$BIN" --config "$CONFIG" >/tmp/pq-lab-capture.log 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 1

fetch() { # <conn-host> <sni> <root-file> <groups> <method> <path> <out>
  local chost="$1" sni="$2" root="$3" groups="$4" method="$5" path="$6" out="$7"
  {
    printf '%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$method" "$path" "$sni"
  } | "$OPENSSL" s_client -connect "$chost:$PORT" -servername "$sni" \
    -CAfile "$CA/roots/$root" -groups "$groups" -tls1_3 -quiet 2>/dev/null \
    | python3 -c 'import sys; d=sys.stdin.buffer.read(); i=d.find(b"\r\n\r\n"); sys.stdout.buffer.write(d[i+4:] if i>=0 else d)' \
    >"$out"
}

H="127.0.0.1"
fetch "$H" lab.postquantumindex.org public.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/base.json"
fetch "$H" hello.lab.postquantumindex.org public.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/hello.json"
fetch "$H" pq-only.lab.postquantumindex.org public.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/pq-only.json"
fetch "$H" p384-only.lab.postquantumindex.org public.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/p384-only.json"
fetch "$H" classical.lab.postquantumindex.org public.pem X25519 GET /hello.json "$OUT/handshake/classical.json"
fetch "$H" mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/mldsa44.json"
fetch "$H" mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/mldsa65.json"
fetch "$H" mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024 GET /hello.json "$OUT/handshake/mldsa87.json"
fetch "$H" mixed.lab.postquantumindex.org classical.pem X25519MLKEM768 GET /hello.json "$OUT/handshake/mixed.json"

fetch "$H" lab.postquantumindex.org public.pem X25519MLKEM768 GET /readyz "$OUT/responses/readyz.json"
fetch "$H" lab.postquantumindex.org public.pem X25519MLKEM768 GET /version "$OUT/responses/version.json"
fetch "$H" lab.postquantumindex.org public.pem X25519MLKEM768 GET /roots/ "$OUT/responses/roots.json"
fetch "$H" hello.lab.postquantumindex.org public.pem X25519MLKEM768 GET /does-not-exist "$OUT/responses/error-404.json"
fetch "$H" hello.lab.postquantumindex.org public.pem X25519MLKEM768 POST /hello.json "$OUT/responses/error-405.json"
printf 'GET /healthz HTTP/1.1\r\nHost: hello.lab.postquantumindex.org\r\nConnection: close\r\n\r\n' | \
  "$OPENSSL" s_client -connect "$H:$PORT" -servername hello.lab.postquantumindex.org \
  -CAfile "$CA/roots/public.pem" -groups X25519MLKEM768 -tls1_3 -quiet 2>/dev/null \
  | python3 -c 'import sys; d=sys.stdin.buffer.read(); i=d.find(b"\r\n\r\n"); sys.stdout.buffer.write(d[i+4:] if i>=0 else d)' \
  >"$OUT/responses/healthz.txt"

# Self-probe -> /status example
PQ_LAB_OPENSSL="$OPENSSL" PQ_LAB_HOSTNAMES="$ROOT/lab/hostnames.json" \
  PQ_LAB_STATUS="$ROOT/lab/.dev/state/status.json" PQ_LAB_ROOTS="$ROOT/lab/.dev/ca/roots" \
  PQ_LAB_PORT=$PORT PQ_LAB_PUBLIC_CA="$CA/roots/public.pem" \
  python3 "$ROOT/lab/scripts/self-probe.py"
fetch "$H" lab.postquantumindex.org public.pem X25519MLKEM768 GET /status "$OUT/responses/status.json"

# readyz 503 with a 3-day leaf, then restore.
LEAF="$ROOT/lab/.dev/ca/leaves/mldsa65"
cp "$LEAF/fullchain.pem" /tmp/fullchain.bak
cp "$LEAF/privkey.pem" /tmp/privkey.bak
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out /tmp/short.key >/dev/null 2>&1
"$OPENSSL" req -new -key /tmp/short.key -out /tmp/short.csr \
  -subj "/O=HelloWorld PC TEST/OU=ML-DSA-65/CN=TEST mldsa65.lab.postquantumindex.org" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:mldsa65.lab.postquantumindex.org\n' >/tmp/short.ext
"$OPENSSL" x509 -req -in /tmp/short.csr \
  -CA "$ROOT/lab/.dev/ca/intermediates/mldsa65-int.pem" \
  -CAkey "$ROOT/lab/.dev/ca/intermediates/mldsa65-int.key" -CAcreateserial \
  -CAserial /tmp/short.srl -out /tmp/short.pem -days 3 -extfile /tmp/short.ext >/dev/null 2>&1
cat /tmp/short.pem "$ROOT/lab/.dev/ca/intermediates/mldsa65-int.pem" >"$LEAF/fullchain.pem"
cp /tmp/short.key "$LEAF/privkey.pem"
kill -HUP $PID
for i in $(seq 1 30); do
  fetch "$H" lab.postquantumindex.org public.pem X25519MLKEM768 GET /readyz "$OUT/responses/readyz-503.json"
  if grep -q '"ready":false' "$OUT/responses/readyz-503.json"; then break; fi
  sleep 0.3
done
cp /tmp/fullchain.bak "$LEAF/fullchain.pem"
cp /tmp/privkey.bak "$LEAF/privkey.pem"
kill -HUP $PID

# 429 example from a non-loopback source address on the container network.
IP="$(hostname -I | awk '{print $1}')"
echo "using container IP $IP for 429 capture" >&2
if ! kill -0 $PID 2>/dev/null; then
  echo "service died before 429 capture:" >&2
  cat /tmp/pq-lab-capture.log >&2
  exit 1
fi
python3 - "$IP" "$PORT" <<'PY'
import socket, sys, time
ip, port = sys.argv[1], int(sys.argv[2])
for _ in range(360):
    s = socket.create_connection((ip, port), timeout=3)
    s.close()
    time.sleep(0.01)
PY
{
  printf 'GET /hello.json HTTP/1.1\r\nHost: hello.lab.postquantumindex.org\r\nConnection: close\r\n\r\n'
} | "$OPENSSL" s_client -connect "$IP:$PORT" -servername hello.lab.postquantumindex.org \
  -CAfile "$CA/roots/public.pem" -groups X25519MLKEM768 -tls1_3 -quiet 2>/dev/null \
  | python3 -c 'import sys; d=sys.stdin.buffer.read(); i=d.find(b"\r\n\r\n"); sys.stdout.buffer.write(d[i+4:] if i>=0 else d)' \
  >"$OUT/responses/error-429.json"
python3 - "$OUT/responses/error-429.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("code") == "rate_limited", d
PY
echo "examples regenerated in Debian 13 / OpenSSL 3.5 container" >&2
