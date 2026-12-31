#!/bin/sh
# Minimal single-node ZooKeeper with a TLS client port using harness cert paths.
set -eu
mkdir -p /conf /data /logs
cp /harness/tls/tls.crt /tmp/tls.crt
cp /harness/tls/tls.key /tmp/tls.key
openssl pkcs12 -export -in /tmp/tls.crt -inkey /tmp/tls.key -out /tmp/server.p12 -name server -passout pass:changeit >/dev/null 2>&1
keytool -importkeystore -srckeystore /tmp/server.p12 -srcstoretype PKCS12 -srcstorepass changeit -destkeystore /conf/server.jks -deststoretype JKS -deststorepass changeit -destkeypass changeit -noprompt >/dev/null 2>&1
keytool -importcert -alias ca -file /tmp/tls.crt -keystore /conf/truststore.jks -storepass changeit -noprompt >/dev/null 2>&1
cat > /conf/zoo.cfg <<'CONF'
tickTime=2000
dataDir=/data
clientPort=2181
secureClientPort=2281
serverCnxnFactory=org.apache.zookeeper.server.NettyServerCnxnFactory
ssl.keyStore.location=/conf/server.jks
ssl.keyStore.password=changeit
ssl.trustStore.location=/conf/truststore.jks
ssl.trustStore.password=changeit
ssl.clientAuth=none
admin.enableServer=false
CONF
export ZOO_CONF_DIR=/conf
export ZOOCFGDIR=/conf
export ZOO_LOG_DIR=/logs
exec /apache-zookeeper-3.9.7-bin/bin/zkServer.sh start-foreground
