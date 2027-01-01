#!/bin/sh
# One HTTPS GET using wget and the test CA; no TLS group options.
set -eu
URL="${1:-https://subject:8443/cdn-cgi/trace}"
if [ -n "${PQ_CLIENT_CERT:-}" ] && [ -n "${PQ_CLIENT_KEY:-}" ]; then
  wget -qO- --ca-certificate="${PQ_INDEX_CA:-/harness/tls/tls.crt}" \
    --certificate="$PQ_CLIENT_CERT" --private-key="$PQ_CLIENT_KEY" "$URL" | grep -q '^kex='
else
  wget -qO- --ca-certificate="${PQ_INDEX_CA:-/harness/tls/tls.crt}" "$URL" | grep -q '^kex='
fi
