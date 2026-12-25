#!/bin/sh
# Minimal sshd start for a product image that already ships OpenSSH. Host keys
# are generated once; no KexAlgorithms/ciphers are set in the default case.
set -eu
mkdir -p /run/sshd /etc/ssh
ssh-keygen -A >/dev/null 2>&1 || true
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  cat "$PQ_INDEX_CONFIG" >> /etc/ssh/sshd_config
fi
exec /usr/sbin/sshd -D -e
