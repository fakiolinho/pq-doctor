#!/bin/sh
# Minimal Mosquitto MQTT-over-TLS listener with cert paths only; no group pins.
set -eu
exec /usr/sbin/mosquitto -c /harness/product/mosquitto.conf -v
