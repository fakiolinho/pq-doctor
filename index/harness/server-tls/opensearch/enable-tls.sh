#!/bin/sh
# Minimal single-node OpenSearch HTTPS listener with harness cert paths.
set -eu
mkdir -p /tmp/opensearch-config /tmp/opensearch-data /tmp/opensearch-logs
cp -r /usr/share/opensearch/config/. /tmp/opensearch-config/
cat > /tmp/opensearch-config/opensearch.yml <<'CONF'
cluster.name: pq-index
node.name: subject
network.host: 0.0.0.0
discovery.type: single-node
path.data: /tmp/opensearch-data
path.logs: /tmp/opensearch-logs
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: /harness/tls/tls.crt
plugins.security.ssl.http.pemkey_filepath: /harness/tls/tls.key
plugins.security.ssl.http.pemtrustedcas_filepath: /harness/tls/tls.crt
plugins.security.ssl.transport.enabled: true
plugins.security.ssl.transport.pemcert_filepath: /harness/tls/tls.crt
plugins.security.ssl.transport.pemkey_filepath: /harness/tls/tls.key
plugins.security.ssl.transport.pemtrustedcas_filepath: /harness/tls/tls.crt
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.allow_unsafe_democertificates: true
CONF
export OPENSEARCH_PATH_CONF=/tmp/opensearch-config
export OPENSEARCH_JAVA_OPTS="-Xms512m -Xmx512m"
exec /usr/share/opensearch/bin/opensearch
