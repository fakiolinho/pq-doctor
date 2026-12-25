#!/bin/sh
# Turn TLS on with the smallest change: a minimal vhost with cert paths only.
# The bundled httpd-ssl.conf is deliberately not used because it sets ciphers
# and protocols; named configs may add SSLOpenSSLConfCmd groups.
set -eu
CONF=/harness/product/default.conf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
if ! grep -qE '^[[:space:]]*LoadModule[[:space:]]+ssl_module' /usr/local/apache2/conf/httpd.conf; then
  printf '\nLoadModule ssl_module modules/mod_ssl.so\n' >> /usr/local/apache2/conf/httpd.conf
fi
cp "$CONF" /usr/local/apache2/conf/extra/pq-tls.conf
printf '\nInclude conf/extra/pq-tls.conf\n' >> /usr/local/apache2/conf/httpd.conf
exec httpd -DFOREGROUND
