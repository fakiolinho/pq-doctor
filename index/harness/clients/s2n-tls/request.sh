#!/bin/sh
# One HTTPS GET using s2n-tls s2nc and the harness test CA; no TLS group options.
set -eu
REQ=/tmp/s2n-request.txt
printf 'GET /cdn-cgi/trace HTTP/1.0\r\nHost: subject\r\n\r\n' > "$REQ"
rc=0
out=$(s2nc --send-file "$REQ" -f "${PQ_INDEX_CA:-/harness/tls/tls.crt}" subject 8443 2>&1) || rc=$?
printf '%s\n' "$out"
printf '%s' "$out" | grep -q 'Handshake: NEGOTIATED' || {
  [ "$rc" -eq 0 ] && rc=1
  exit "$rc"
}
exit 0
