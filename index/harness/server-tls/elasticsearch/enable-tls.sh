#!/bin/sh
# Minimal single-node Elasticsearch HTTPS listener with harness cert paths.
set -eu
mkdir -p /tmp/es-config /tmp/es-data /tmp/es-logs
cp -r /usr/share/elasticsearch/config/. /tmp/es-config/
cp /harness/tls/tls.crt /tmp/es-config/tls.crt
cp /harness/tls/tls.key /tmp/es-config/tls.key
cat > /tmp/es-config/elasticsearch.yml <<'CONF'
cluster.name: pq-index
node.name: subject
discovery.type: single-node
network.host: 0.0.0.0
http.port: 9200
path.data: /tmp/es-data
path.logs: /tmp/es-logs
xpack.security.enabled: true
xpack.security.http.ssl.enabled: true
xpack.security.http.ssl.certificate: tls.crt
xpack.security.http.ssl.key: tls.key
xpack.security.transport.ssl.enabled: true
xpack.security.transport.ssl.certificate: tls.crt
xpack.security.transport.ssl.key: tls.key
xpack.security.transport.ssl.verification_mode: certificate
xpack.security.enrollment.enabled: false
xpack.ml.enabled: false
CONF
export ES_PATH_CONF=/tmp/es-config
export ES_JAVA_OPTS="-Xms512m -Xmx512m"
exec /usr/share/elasticsearch/bin/elasticsearch
