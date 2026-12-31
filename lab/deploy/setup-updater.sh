#!/usr/bin/env bash
# Run ONCE by the owner as root on the server to install the pull-deploy
# updater timer, helper and public key. The repository does not run this.
#
#   PQ_LAB_RELEASES_URL=https://raw.githubusercontent.com/<owner>/<repo>/lab-releases \
#     sudo lab/deploy/setup-updater.sh /path/to/pq-lab-release-signing.pub.pem
#
# PQ_LAB_RELEASES_URL has NO default and is required. The public key is the
# Ed25519 key whose private half signs SHA256SUMS in the Lab workflow; the
# private key lives only in the GitHub Actions secret PQ_LAB_SIGNING_KEY.
set -euo pipefail

PUBKEY="${1:?usage: setup-updater.sh <public-key.pem>}"
: "${PQ_LAB_RELEASES_URL:?set PQ_LAB_RELEASES_URL (no default)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run as root" >&2
  exit 1
fi
if [ ! -f "$PUBKEY" ]; then
  echo "error: public key not found: $PUBKEY" >&2
  exit 1
fi
if ! openssl pkey -pubin -in "$PUBKEY" -noout >/dev/null 2>&1; then
  echo "error: not a PEM public key: $PUBKEY" >&2
  exit 1
fi
if ! openssl pkey -pubin -in "$PUBKEY" -noout -text 2>/dev/null | grep -q "ED25519"; then
  echo "error: $PUBKEY is not an Ed25519 public key" >&2
  exit 1
fi
for cmd in openssl python3 curl sudo systemctl sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command not found on server: $cmd" >&2
    exit 1
  fi
done
for f in lab/deploy/pq-lab-updater.py lab/deploy/pq-lab-install \
  lab/deploy/pq-lab-updater.service lab/deploy/pq-lab-updater.timer; do
  if [ ! -f "$ROOT/$f" ]; then
    echo "error: missing $ROOT/$f (copy the lab/deploy directory from the repository)"
    exit 1
  fi
done

if ! id pq-lab-updater >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/pq-lab-updater --shell /usr/sbin/nologin \
    --comment "PQ LAB pull-deploy updater" pq-lab-updater
fi
install -d -m 0700 -o pq-lab-updater -g pq-lab-updater /var/lib/pq-lab-updater
install -d -m 0700 -o pq-lab-updater -g pq-lab-updater /var/lib/pq-lab-updater/staging
install -d -m 0700 -o root -g root /var/lib/pq-lab-helper
install -d -m 0755 -o root -g root /etc/pq-lab
install -d -m 0755 -o root -g root /usr/local/lib/pq-lab

install -m 0644 -o root -g root "$PUBKEY" /etc/pq-lab/release-signing.pub.pem
install -m 0755 -o root -g root "$ROOT/lab/deploy/pq-lab-updater.py" /usr/local/lib/pq-lab/pq-lab-updater.py
install -m 0755 -o root -g root "$ROOT/lab/deploy/pq-lab-install" /usr/local/sbin/pq-lab-install
install -m 0644 -o root -g root "$ROOT/lab/deploy/pq-lab-updater.service" /etc/systemd/system/pq-lab-updater.service
install -m 0644 -o root -g root "$ROOT/lab/deploy/pq-lab-updater.timer" /etc/systemd/system/pq-lab-updater.timer

cat >/etc/pq-lab/updater.env <<EOF
PQ_LAB_RELEASES_URL=$PQ_LAB_RELEASES_URL
PQ_LAB_PUBLIC_KEY=/etc/pq-lab/release-signing.pub.pem
PQ_LAB_STATE_DIR=/var/lib/pq-lab-updater
EOF
chmod 0644 /etc/pq-lab/updater.env

cat >/etc/sudoers.d/pq-lab-updater <<'SUDO'
Defaults:pq-lab-updater !requiretty
pq-lab-updater ALL=(root) NOPASSWD: /usr/local/sbin/pq-lab-install
SUDO
chmod 0440 /etc/sudoers.d/pq-lab-updater
visudo -cf /etc/sudoers.d/pq-lab-updater >/dev/null

systemctl daemon-reload
systemctl enable --now pq-lab-updater.timer
echo "pq-lab updater timer installed; check: systemctl status pq-lab-updater.timer"
