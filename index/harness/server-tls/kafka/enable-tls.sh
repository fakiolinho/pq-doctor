#!/bin/sh
# Minimal single-node Kafka broker with TLS required on 9092 using the test certificate.
set -eu
mkdir -p /etc/kafka/secrets
openssl pkcs12 -export \
  -in /harness/tls/tls.crt \
  -inkey /harness/tls/tls.key \
  -out /etc/kafka/secrets/server.p12 \
  -name server \
  -passout pass:changeit \
  -certfile /harness/tls/tls.crt
printf 'changeit' > /etc/kafka/secrets/keypass
printf 'changeit' > /etc/kafka/secrets/storepass
keytool -importcert -alias ca -file /harness/tls/tls.crt -keystore /etc/kafka/secrets/truststore.p12 -storetype PKCS12 -storepass changeit -noprompt >/dev/null 2>&1
export KAFKA_NODE_ID=1
export KAFKA_PROCESS_ROLES=broker,controller
export KAFKA_LISTENERS=SSL://0.0.0.0:9092,CONTROLLER://0.0.0.0:9093
export KAFKA_ADVERTISED_LISTENERS=SSL://subject:9092
export KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER
export KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,SSL:SSL
export KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093
export KAFKA_INTER_BROKER_LISTENER_NAME=SSL
export KAFKA_SSL_KEYSTORE_FILENAME=server.p12
export KAFKA_SSL_KEYSTORE_TYPE=PKCS12
export KAFKA_SSL_KEY_CREDENTIALS=keypass
export KAFKA_SSL_KEYSTORE_CREDENTIALS=storepass
export KAFKA_SSL_CLIENT_AUTH=none
export KAFKA_SSL_TRUSTSTORE_LOCATION=/etc/kafka/secrets/truststore.p12
export KAFKA_SSL_TRUSTSTORE_PASSWORD=changeit
export KAFKA_SSL_TRUSTSTORE_TYPE=PKCS12
export KAFKA_SSL_ENDPOINT_IDENTIFICATION_ALGORITHM=""
export KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1
export KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1
export KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1
exec /etc/kafka/docker/run
