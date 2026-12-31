#!/usr/bin/env bash
# Capture real local handshake JSON and response examples under lab/examples/.
# Uses the dev CA (lab/testca/dev-ca.sh) and a local pq-lab on 127.0.0.1:8443.
# Canonical public examples are generated in the Debian 13 / OpenSSL 3.5 container
# by lab/scripts/capture_examples_container.sh (429 needs a non-loopback source).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OPENSSL="${OPENSSL_BIN:-openssl}"
CONFIG="${PQ_LAB_DEV_CONFIG:-$ROOT/lab/.dev/config.toml}"
CA="$ROOT/lab/.dev/ca/roots"
OUT="$ROOT/lab/examples"
BIN="${PQ_LAB_BIN:-$ROOT/target/debug/pq-lab}"

mkdir -p "$OUT/handshake" "$OUT/responses"

PORT="$(python3 - "$CONFIG" <<'PY'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
print(re.search(r'listen\s*=\s*"[^"]*:(\d+)"', text).group(1))
PY
)"

"$BIN" --config "$CONFIG" >"$ROOT/lab/.dev/capture.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 1

fetch() { # <sni> <root-file> <groups> <path> <out>
  local sni="$1" root="$2" groups="$3" path="$4" out="$5"
  {
    printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$path" "$sni"
  } | "$OPENSSL" s_client -connect 127.0.0.1:"$PORT" -servername "$sni" \
    -CAfile "$CA/$root" -groups "$groups" -tls1_3 -quiet 2>/dev/null \
    | python3 -c 'import sys; d=sys.stdin.buffer.read(); i=d.find(b"\r\n\r\n"); sys.stdout.buffer.write(d[i+4:] if i>=0 else d)' \
    >"$out"
}

fetch lab.postquantumindex.org public.pem X25519MLKEM768 /hello.json "$OUT/handshake/base.json"
fetch hello.lab.postquantumindex.org public.pem X25519MLKEM768 /hello.json "$OUT/handshake/hello.json"
fetch pq-only.lab.postquantumindex.org public.pem X25519MLKEM768 /hello.json "$OUT/handshake/pq-only.json"
fetch p384-only.lab.postquantumindex.org public.pem X25519MLKEM768 /hello.json "$OUT/handshake/p384-only.json"
fetch classical.lab.postquantumindex.org public.pem X25519 /hello.json "$OUT/handshake/classical.json"
fetch mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768 /hello.json "$OUT/handshake/mldsa44.json"
fetch mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768 /hello.json "$OUT/handshake/mldsa65.json"
fetch mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024 /hello.json "$OUT/handshake/mldsa87.json"
fetch mixed.lab.postquantumindex.org classical.pem X25519MLKEM768 /hello.json "$OUT/handshake/mixed.json"

fetch lab.postquantumindex.org public.pem X25519MLKEM768 /readyz "$OUT/responses/readyz.json"
fetch lab.postquantumindex.org public.pem X25519MLKEM768 /version "$OUT/responses/version.json"
fetch lab.postquantumindex.org public.pem X25519MLKEM768 /status "$OUT/responses/status.json"
fetch lab.postquantumindex.org public.pem X25519MLKEM768 /roots/ "$OUT/responses/roots.json"

# 404 and 405 JSON examples
fetch hello.lab.postquantumindex.org public.pem X25519MLKEM768 /does-not-exist "$OUT/responses/error-404.json"
{
  printf 'POST /hello.json HTTP/1.1\r\nHost: hello.lab.postquantumindex.org\r\nConnection: close\r\n\r\n'
} | "$OPENSSL" s_client -connect 127.0.0.1:"$PORT" -servername hello.lab.postquantumindex.org \
  -CAfile "$CA/public.pem" -groups X25519MLKEM768 -tls1_3 -quiet 2>/dev/null \
  | python3 -c 'import sys; d=sys.stdin.buffer.read(); i=d.find(b"\r\n\r\n"); sys.stdout.buffer.write(d[i+4:] if i>=0 else d)' \
  >"$OUT/responses/error-405.json"

# healthz text example
{
  printf 'GET /healthz HTTP/1.1\r\nHost: hello.lab.postquantumindex.org\r\nConnection: close\r\n\r\n'
} | "$OPENSSL" s_client -connect 127.0.0.1:"$PORT" -servername hello.lab.postquantumindex.org \
  -CAfile "$CA/public.pem" -groups X25519MLKEM768 -tls1_3 -quiet 2>/dev/null \
  | python3 -c 'import sys; d=sys.stdin.buffer.read(); i=d.find(b"\r\n\r\n"); sys.stdout.buffer.write(d[i+4:] if i>=0 else d)' \
  >"$OUT/responses/healthz.txt"

echo "captured examples under $OUT" >&2
