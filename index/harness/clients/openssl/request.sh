#!/bin/sh
# One HTTPS GET using the runtime's standard library (here the openssl CLI)
# and the test CA. No third-party HTTP library and no TLS group options.
set -eu
URL="${1:-https://subject:8443/cdn-cgi/trace}"
HOSTPORT="${URL#https://}"
HOSTPORT="${HOSTPORT%%/*}"
HOST="${HOSTPORT%%:*}"
PORT="${HOSTPORT##*:}"
if [ -n "${PQ_CLIENT_CERT:-}" ] && [ -n "${PQ_CLIENT_KEY:-}" ]; then
  printf 'GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$HOST" \
    | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" \
        -CAfile "${PQ_INDEX_CA:-/harness/tls/tls.crt}" \
        -cert "$PQ_CLIENT_CERT" -key "$PQ_CLIENT_KEY" -quiet \
    | grep -q '^kex='
else
  printf 'GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$HOST" \
    | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" \
        -CAfile "${PQ_INDEX_CA:-/harness/tls/tls.crt}" -quiet \
    | grep -q '^kex='
fi
