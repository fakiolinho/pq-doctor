#!/usr/bin/env bash
# One-time (idempotent) provisioning for the PQ LAB Hetzner VM.
# Run as root on Debian 13 by the owner (usually via lab/deploy/deploy.sh).
# It does not create cloud resources, DNS records or payment methods.
set -euo pipefail

STAGE="${1:-/tmp/pq-lab-stage}"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: provision.sh must run as root" >&2
  exit 1
fi

# OpenSSL 3.5 is required for ML-KEM TLS groups and ML-DSA certificates.
VERSION="$(openssl version | awk '{print $2}')"
MAJOR_MINOR="$(printf '%s' "$VERSION" | awk -F. '{print $1"."$2}')"
if ! awk -v v="$MAJOR_MINOR" 'BEGIN { split(v,a,"."); exit !(a[1] > 3 || (a[1] == 3 && a[2] >= 5)) }'; then
  echo "error: OpenSSL 3.5+ is required; found $VERSION" >&2
  exit 1
fi
echo "OpenSSL $VERSION OK"

if [ -r /etc/os-release ]; then
  . /etc/os-release
  if [ "${ID:-}" != "debian" ] || [ "${VERSION_ID:-}" != "13" ]; then
    echo "warning: expected Debian 13, found ${PRETTY_NAME:-unknown}" >&2
  fi
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  unattended-upgrades openssl ca-certificates python3 \
  certbot python3-certbot-dns-cloudflare

cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

if ! id pq-lab >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/pq-lab --shell /usr/sbin/nologin --user-group pq-lab
fi

install -d -m 0750 -o root -g pq-lab /etc/pq-lab
install -d -m 0750 -o root -g pq-lab /etc/pq-lab/public
install -d -m 0755 -o root -g root /etc/pq-lab/roots
install -d -m 0750 -o root -g pq-lab /etc/pq-lab/testca
install -d -m 0750 -o root -g pq-lab /etc/pq-lab/leaves
install -d -m 0750 -o pq-lab -g pq-lab /var/lib/pq-lab
install -d -m 0755 -o root -g root /usr/local/lib/pq-lab

install -m 0755 -o root -g root "$STAGE/pq-lab" /usr/local/bin/pq-lab
install -m 0644 -o root -g root "$STAGE/hostnames.json" /etc/pq-lab/hostnames.json
install -m 0644 -o root -g root "$STAGE"/roots/*.pem /etc/pq-lab/roots/
if [ ! -f /etc/pq-lab/config.toml ]; then
  install -m 0640 -o root -g pq-lab "$STAGE/config.example.toml" /etc/pq-lab/config.toml
fi

install -m 0755 -o root -g root "$STAGE/self-probe.py" /usr/local/sbin/pq-lab-self-probe.py
install -m 0755 -o root -g root "$STAGE/self-probe.sh" /usr/local/sbin/pq-lab-self-probe.sh
install -m 0755 -o root -g root "$STAGE/renew-leaves.sh" /usr/local/sbin/pq-lab-renew-leaves.sh
install -m 0755 -o root -g root "$STAGE/issue-leaves.sh" /usr/local/lib/pq-lab/issue-leaves.sh
install -m 0755 -o root -g root "$STAGE/pq-lab-deploy" /usr/local/sbin/pq-lab-deploy
install -m 0755 -o root -g root "$STAGE/setup-deploy-user.sh" /usr/local/sbin/pq-lab-setup-deploy-user.sh
install -m 0755 -o root -g root "$STAGE/certbot-deploy.sh" /usr/local/sbin/pq-lab-certbot-deploy.sh
install -m 0755 -o root -g root "$STAGE/issue-public-cert.sh" /usr/local/sbin/pq-lab-issue-public-cert.sh

for unit in pq-lab.service pq-lab-selfprobe.service pq-lab-selfprobe.timer \
  pq-lab-leaves.service pq-lab-leaves.timer; do
  install -m 0644 -o root -g root "$STAGE/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload

# Test CA intermediates are copied separately by the owner from the offline
# init-ca output; never from the repository.
if [ -d /etc/pq-lab/testca ] && ls /etc/pq-lab/testca/*-int.key >/dev/null 2>&1; then
  chown root:pq-lab /etc/pq-lab/testca/* /etc/pq-lab/leaves 2>/dev/null || true
  chmod 0640 /etc/pq-lab/testca/*-int.key /etc/pq-lab/testca/*.pem 2>/dev/null || true
fi

systemctl enable pq-lab-selfprobe.timer pq-lab-leaves.timer >/dev/null 2>&1 || true
if systemctl is-active --quiet pq-lab.service; then
  systemctl restart pq-lab.service
fi
echo "provisioning complete; see lab/RUNBOOK.md for the one-time certificate and root-key steps"
