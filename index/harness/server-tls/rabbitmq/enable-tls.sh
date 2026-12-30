#!/bin/sh
# Minimal RabbitMQ server with TLS on 5671 using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
chown -R rabbitmq:rabbitmq /tmp/pq-tls
chmod 640 /tmp/pq-tls/tls.key
cp /harness/product/rabbitmq.conf /etc/rabbitmq/rabbitmq.conf
chown rabbitmq:rabbitmq /etc/rabbitmq/rabbitmq.conf
exec docker-entrypoint.sh rabbitmq-server
