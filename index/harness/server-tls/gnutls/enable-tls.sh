#!/bin/sh
# Minimal GnuTLS server with cert paths only and default priorities.
set -eu
exec gnutls-serv --port 4433 --http \
  --x509certfile /harness/tls/tls.crt \
  --x509keyfile /harness/tls/tls.key
