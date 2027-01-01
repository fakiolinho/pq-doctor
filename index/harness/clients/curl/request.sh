#!/bin/sh
# One HTTPS GET using curl and the test CA; no TLS group options.
set -eu
URL="${1:-https://subject:8443/cdn-cgi/trace}"
if [ -n "${PQ_CLIENT_CERT:-}" ] && [ -n "${PQ_CLIENT_KEY:-}" ]; then
  curl -fsS --cacert "${PQ_INDEX_CA:-/harness/tls/tls.crt}" \
    --cert "$PQ_CLIENT_CERT" --key "$PQ_CLIENT_KEY" "$URL" | grep -q '^kex='
else
  curl -fsS --cacert "${PQ_INDEX_CA:-/harness/tls/tls.crt}" "$URL" | grep -q '^kex='
fi
