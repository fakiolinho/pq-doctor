#!/usr/bin/env bash
# One-time public certificate issuance with certbot DNS-01 (Cloudflare plugin).
# The owner creates a DNS API token scoped to the one zone (Zone:DNS:Edit for
# postquantumindex.org) and stores it root-only in /etc/pq-lab/cloudflare.ini:
#   dns_cloudflare_api_token = <token>
# Renewal is handled by certbot.timer; it calls pq-lab-certbot-deploy.sh.
set -euo pipefail
CRED="${PQ_LAB_DNS_CREDENTIALS:-/etc/pq-lab/cloudflare.ini}"
if [ "$(id -u)" -ne 0 ]; then
  echo "error: run as root" >&2
  exit 1
fi
if [ ! -f "$CRED" ]; then
  echo "error: $CRED is missing; create it root-only with the scoped DNS token" >&2
  exit 1
fi
chmod 600 "$CRED"
certbot certonly --non-interactive --agree-tos --dns-cloudflare \
  --force-renewal --key-type ecdsa --elliptic-curve secp384r1 \
  --dns-cloudflare-credentials "$CRED" \
  --dns-cloudflare-propagation-seconds 30 \
  --cert-name pq-lab-public \
  -d lab.postquantumindex.org -d '*.lab.postquantumindex.org' \
  --deploy-hook /usr/local/sbin/pq-lab-certbot-deploy.sh
/usr/local/sbin/pq-lab-certbot-deploy.sh || RENEWED_LINEAGE=/etc/letsencrypt/live/pq-lab-public /usr/local/sbin/pq-lab-certbot-deploy.sh
systemctl restart certbot.timer >/dev/null 2>&1 || true
