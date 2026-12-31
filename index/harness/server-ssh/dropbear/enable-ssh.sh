#!/bin/sh
# Minimal Dropbear sshd start with a generated host key; no KEX pins.
set -eu
mkdir -p /etc/dropbear
dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key >/dev/null 2>&1 || true
exec /usr/sbin/dropbear -F -E -p 22
