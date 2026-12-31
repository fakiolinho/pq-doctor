#!/usr/bin/env bash
# certbot deploy hook: copy the renewed public certificate to /etc/pq-lab/public
# with group pq-lab readability, then ask pq-lab to reload without dropping
# open connections (it also polls for changed files every 15 seconds).
set -euo pipefail
RENEWED_LINEAGE="${RENEWED_LINEAGE:-/etc/letsencrypt/live/pq-lab-public}"
install -d -m 0750 -o root -g pq-lab /etc/pq-lab/public
install -m 0644 -o root -g pq-lab "$RENEWED_LINEAGE/fullchain.pem" /etc/pq-lab/public/fullchain.pem
install -m 0640 -o root -g pq-lab "$RENEWED_LINEAGE/privkey.pem" /etc/pq-lab/public/privkey.pem
if systemctl is-active --quiet pq-lab.service; then
  systemctl kill -s HUP pq-lab.service
fi
