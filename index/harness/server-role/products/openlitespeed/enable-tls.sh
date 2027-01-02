#!/bin/sh
# Minimal OpenLiteSpeed HTTPS listener with harness cert paths; no TLS group pins.
set -eu
CONF=/harness/product/default.conf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
cp "$CONF" /usr/local/lsws/conf/httpd_config.conf
if [ -n "${PQ_INDEX_MTLS:-}" ]; then
  cp /harness/product/mtls-docker.conf /usr/local/lsws/conf/templates/docker.conf
else
  cp /harness/product/docker.conf /usr/local/lsws/conf/templates/docker.conf
fi
exec /usr/local/lsws/bin/lshttpd -d
