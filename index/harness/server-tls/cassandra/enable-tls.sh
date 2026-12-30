#!/bin/sh
# Minimal single-node Cassandra server with client TLS enabled on 9042.
# The official image has keytool but not openssl, so generate the test
# keystore inside the container with the bundled JDK.
set -eu
if [ -f /harness/tls/server.p12 ]; then
  cp /harness/tls/server.p12 /tmp/cassandra-server.p12
else
  keytool -genkeypair \
    -alias server \
    -keyalg RSA -keysize 2048 -validity 1 \
    -dname "CN=localhost" \
    -ext "SAN=dns:localhost,ip:127.0.0.1" \
    -keystore /tmp/cassandra-server.p12 \
    -storetype PKCS12 \
    -storepass changeit -keypass changeit >/dev/null 2>&1
fi
awk '
/^client_encryption_options:/ { inblock=1; print; next }
inblock && /^[^ #]/ { inblock=0 }
inblock && /^[ ]+enabled:/ { sub(/enabled:.*/, "enabled: true"); print; next }
inblock && /^[ ]+#?keystore:/ { match($0, /^[ ]*/); indent=substr($0, 1, RLENGTH); print indent "keystore: /tmp/cassandra-server.p12"; next }
inblock && /^[ ]+#?keystore_password:/ { match($0, /^[ ]*/); indent=substr($0, 1, RLENGTH); print indent "keystore_password: changeit"; next }
inblock && /^[ ]+#?store_type:/ { match($0, /^[ ]*/); indent=substr($0, 1, RLENGTH); print indent "store_type: PKCS12"; next }
{ print }
' /etc/cassandra/cassandra.yaml > /tmp/cassandra.yaml
cp /tmp/cassandra.yaml /etc/cassandra/cassandra.yaml
exec docker-entrypoint.sh cassandra -f
