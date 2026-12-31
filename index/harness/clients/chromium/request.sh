#!/bin/sh
# One HTTPS GET using headless Chromium's default network stack.
# The harness leaf certificate is pinned for this test only; no TLS group options.
set -eu
CERT="${PQ_INDEX_CERT:-/harness/tls/leaf.crt}"
SPKI=$(openssl x509 -in "$CERT" -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A)
out=$(timeout 45 chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
  --ignore-certificate-errors-spki-list="$SPKI" \
  --dump-dom https://subject:8443/cdn-cgi/trace 2>/tmp/chromium.err) || {
  cat /tmp/chromium.err >&2
  exit 1
}
printf '%s\n' "$out"
printf '%s' "$out" | grep -q 'kex='
