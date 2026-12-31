#!/bin/sh
# Minimal TLS-only memcached with cert paths only; no group or protocol pins.
set -eu
exec memcached -u memcache -p 11211 -U 0 -Z -o ssl_chain_cert=/harness/tls/tls.crt,ssl_key=/harness/tls/tls.key -m 64
