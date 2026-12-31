#!/bin/sh
# Minimal Neo4j HTTPS connector with harness cert paths and default JSSE settings.
set -eu
mkdir -p /var/lib/neo4j/certificates/https
cp /harness/tls/tls.crt /var/lib/neo4j/certificates/https/public.crt
cp /harness/tls/tls.key /var/lib/neo4j/certificates/https/private.key
chown -R neo4j:neo4j /var/lib/neo4j/certificates
sed -i 's/^server.https.enabled=false/server.https.enabled=true/' /var/lib/neo4j/conf/neo4j.conf
cat >> /var/lib/neo4j/conf/neo4j.conf <<'CONF'
server.https.listen_address=0.0.0.0:7473
dbms.ssl.policy.https.enabled=true
dbms.ssl.policy.https.base_directory=certificates/https
dbms.ssl.policy.https.private_key=private.key
dbms.ssl.policy.https.public_certificate=public.crt
dbms.ssl.policy.https.client_auth=NONE
CONF
export NEO4J_AUTH=none
exec /startup/docker-entrypoint.sh neo4j
