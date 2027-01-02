#!/bin/sh
# Minimal Tomcat HTTPS connector using the bundled JSSE provider; no TLS group pins.
set -eu
CONF=/harness/product/server.xml
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
if [ -n "${PQ_INDEX_MTLS:-}" ] && [ -f /harness/tls/ca.crt ]; then
  rm -f /tmp/pq-truststore.p12
  keytool -importcert -noprompt -alias pq-ca \
    -file /harness/tls/ca.crt \
    -keystore /tmp/pq-truststore.p12 \
    -storetype PKCS12 -storepass changeit >/dev/null 2>&1
fi
cp "$CONF" /usr/local/tomcat/conf/server.xml
exec /usr/local/tomcat/bin/catalina.sh run
