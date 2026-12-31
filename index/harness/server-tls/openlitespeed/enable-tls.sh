#!/bin/sh
# Minimal OpenLiteSpeed HTTPS listener with harness cert paths; no TLS group pins.
set -eu
CONF=/usr/local/lsws/conf/httpd_config.conf
sed -i 's|address                 \*:443|address                 *:8443|' "$CONF"
sed -i 's|keyFile                 /usr/local/lsws/admin/conf/webadmin.key|keyFile                 /harness/tls/tls.key|' "$CONF"
sed -i 's|certFile                /usr/local/lsws/admin/conf/webadmin.crt|certFile                /harness/tls/tls.crt|' "$CONF"
sed -i 's|keyFile               /root/.acme.sh/certs/$VH_NAME_ecc/$VH_NAME.key|keyFile               /harness/tls/tls.key|' /usr/local/lsws/conf/templates/docker.conf
sed -i 's|certFile              /root/.acme.sh/certs/$VH_NAME_ecc/fullchain.cer|certFile              /harness/tls/tls.crt|' /usr/local/lsws/conf/templates/docker.conf
/usr/local/lsws/bin/lswsctrl start >/dev/null 2>&1 || true
exec /usr/local/lsws/bin/lshttpd -d
