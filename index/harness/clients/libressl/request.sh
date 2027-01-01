#!/bin/sh
# One HTTPS GET using LibreSSL's openssl s_client and the test CA.
set -eu
URL="${1:-https://subject:8443/cdn-cgi/trace}"
HOSTPORT="${URL#https://}"
HOSTPORT="${HOSTPORT%%/*}"
HOST="${HOSTPORT%%:*}"
PORT="${HOSTPORT##*:}"
if [ -n "${PQ_CLIENT_CERT:-}" ] && [ -n "${PQ_CLIENT_KEY:-}" ]; then
  printf 'GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$HOST" \
    | /usr/bin/libressl-openssl s_client -connect "$HOST:$PORT" -servername "$HOST" \
        -CAfile "${PQ_INDEX_CA:-/harness/tls/tls.crt}" \
        -cert "$PQ_CLIENT_CERT" -key "$PQ_CLIENT_KEY" -quiet \
    | grep -q '^kex='
else
  printf 'GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$HOST" \
    | /usr/bin/libressl-openssl s_client -connect "$HOST:$PORT" -servername "$HOST" \
        -CAfile "${PQ_INDEX_CA:-/harness/tls/tls.crt}" -quiet \
    | grep -q '^kex='
fi
