#!/bin/sh
# One HTTPS GET using curl and the test CA; no TLS group options.
set -eu
URL="${1:-https://subject:8443/cdn-cgi/trace}"
curl -fsS --cacert "${PQ_INDEX_CA:-/pq-index/tls/tls.crt}" "$URL" | grep -q '^kex='
