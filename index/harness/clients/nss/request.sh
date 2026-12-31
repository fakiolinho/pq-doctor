#!/bin/sh
# One HTTPS GET using NSS tstclnt and the test CA; no TLS group options.
set -eu
DB=/tmp/nssdb
REQ=/tmp/nss-request.txt
rm -rf "$DB"
mkdir -p "$DB"
certutil -d "sql:$DB" -N --empty-password >/dev/null 2>&1
certutil -d "sql:$DB" -A -n pq-index-ca -t "C,," -i "${PQ_INDEX_CA:-/harness/tls/tls.crt}" >/dev/null 2>&1
printf 'GET /cdn-cgi/trace HTTP/1.0\r\nHost: subject\r\n\r\n' > "$REQ"
out=$(tstclnt -h subject -p 8443 -d "sql:$DB" -A "$REQ" 2>&1) || {
  printf '%s\n' "$out" >&2
  exit 1
}
printf '%s\n' "$out"
printf '%s' "$out" | grep -q '^kex='
