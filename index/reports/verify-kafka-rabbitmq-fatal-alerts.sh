#!/bin/sh
# Re-run the independent OpenSSL s_client check behind the Kafka 4.4 and
# RabbitMQ 4.3 fatal-alert notes in the index.
#
# Usage:
#   OPENSSL=/path/to/openssl-3.6 sh index/reports/verify-kafka-rabbitmq-fatal-alerts.sh
#
# The script pulls the exact image digests recorded by the index, starts each
# service with the index harness test certificate, and runs OpenSSL s_client
# against the real listener. It prints the transcript to stdout.
set -eu

OPENSSL="${OPENSSL:-openssl}"
KAFKA_IMAGE="${KAFKA_IMAGE:-docker.io/apache/kafka@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f}"
RABBITMQ_IMAGE="${RABBITMQ_IMAGE:-docker.io/library/rabbitmq@sha256:c753a7f0ff877ef3239894284932331d120dc09845b02c452408dd3ce49c2a17}"
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
HARNESS="$ROOT/index/harness/server-tls"

case "$("$OPENSSL" version)" in
  "OpenSSL 3."[5-9]*|"OpenSSL 4."*) ;;
  *) echo "need OpenSSL 3.5 or newer, got $("$OPENSSL" version)" >&2; exit 2 ;;
esac

TMP="$(mktemp -d "${TMPDIR:-/tmp}/pq-fatal-alerts.XXXXXX")"
cleanup() {
  docker rm -f pq-fatal-kafka pq-fatal-rabbitmq >/dev/null 2>&1 || true
  docker network rm pq-fatal-net >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -keyout "$TMP/tls.key" -out "$TMP/tls.crt" >/dev/null 2>&1
chmod 755 "$TMP"
chmod 644 "$TMP/tls.crt" "$TMP/tls.key"

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_log() {
  name="$1"; pattern="$2"; limit="${3:-120}"
  i=0
  while [ "$i" -lt "$limit" ]; do
    if docker logs "$name" 2>&1 | grep -q "$pattern"; then return 0; fi
    if ! docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true; then
      echo "container $name exited before $pattern" >&2
      docker logs "$name" >&2 || true
      return 1
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "timed out waiting for $pattern on $name" >&2
  docker logs "$name" >&2 || true
  return 1
}

run_client() {
  port="$1"; label="$2"; shift 2
  echo "### $label"
  set +e
  out="$("$OPENSSL" s_client -connect "127.0.0.1:$port" -tls1_3 -servername localhost \
    -CAfile "$TMP/tls.crt" "$@" </dev/null 2>&1)"
  rc=$?
  set -e
  printf '%s\n' "$out" | grep -E "Protocol|Cipher|Peer Temp Key|Negotiated TLS|alert|Alert|Verify return code|error:" | head -12 || true
  echo "exit=$rc"
  echo
}

docker pull "$KAFKA_IMAGE" >/dev/null
docker pull "$RABBITMQ_IMAGE" >/dev/null
echo "Kafka image: $KAFKA_IMAGE"
docker image inspect "$KAFKA_IMAGE" --format '  image id {{.Id}}'
echo "RabbitMQ image: $RABBITMQ_IMAGE"
docker image inspect "$RABBITMQ_IMAGE" --format '  image id {{.Id}}'
echo

docker network create pq-fatal-net >/dev/null
KAFKA_PORT="$(free_port)"
docker run -d --name pq-fatal-kafka --network pq-fatal-net \
  --network-alias subject -p "127.0.0.1:$KAFKA_PORT:9092" \
  -v "$TMP:/harness/tls:ro" -v "$HARNESS/kafka:/harness/product:ro" \
  --entrypoint sh "$KAFKA_IMAGE" /harness/product/enable-tls.sh >/dev/null
wait_log pq-fatal-kafka "Kafka Server started" 180
echo "## Kafka 4.4.0 (apache/kafka:4.4.0)"
docker exec pq-fatal-kafka sh -c 'java -version 2>&1 | head -1' | sed 's/^/  JDK: /'
run_client "$KAFKA_PORT" "default client"
run_client "$KAFKA_PORT" "client offering only X25519MLKEM768" -groups X25519MLKEM768
run_client "$KAFKA_PORT" "client offering only X25519" -groups X25519
docker rm -f pq-fatal-kafka >/dev/null

RABBIT_PORT="$(free_port)"
docker run -d --name pq-fatal-rabbitmq --network pq-fatal-net \
  --network-alias subject -p "127.0.0.1:$RABBIT_PORT:5671" \
  -v "$TMP:/harness/tls:ro" -v "$HARNESS/rabbitmq:/harness/product:ro" \
  --entrypoint sh "$RABBITMQ_IMAGE" /harness/product/enable-tls.sh >/dev/null
wait_log pq-fatal-rabbitmq "Server startup complete" 180
echo "## RabbitMQ 4.3 (rabbitmq:4.3)"
docker exec pq-fatal-rabbitmq sh -c 'openssl version 2>/dev/null || true' | sed 's/^/  OpenSSL: /'
run_client "$RABBIT_PORT" "default client"
run_client "$RABBIT_PORT" "client offering only X25519MLKEM768" -groups X25519MLKEM768
run_client "$RABBIT_PORT" "client offering only X25519" -groups X25519
docker rm -f pq-fatal-rabbitmq >/dev/null
