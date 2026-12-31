#!/bin/sh
# One HTTPS GET using wget and the test CA; no TLS group options.
set -eu
URL="${1:-https://subject:8443/cdn-cgi/trace}"
wget -qO- --ca-certificate="${PQ_INDEX_CA:-/harness/tls/tls.crt}" "$URL" | grep -q '^kex='
