#!/usr/bin/env bash
# Run ONCE by the owner as root on the server (for example through the Hetzner
# Cloud Console). Creates the restricted pq-lab-deploy user and installs the
# provided public key with a forced command. The owner creates the user and
# installs the key; this repository never creates accounts or keys itself.
#
#   sudo lab/deploy/setup-deploy-user.sh /path/to/deploy_key.pub
#
# The key can only run /usr/local/sbin/pq-lab-deploy (as root via sudo):
# no shell, no pty, no port/agent/X11 forwarding.
set -euo pipefail
PUBKEY="${1:?usage: setup-deploy-user.sh <public-key-file>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WRAPPER="${PQ_LAB_DEPLOY_WRAPPER:-$HERE/pq-lab-deploy}"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run as root" >&2
  exit 1
fi
if [ ! -f "$PUBKEY" ]; then
  echo "error: public key file not found: $PUBKEY" >&2
  exit 1
fi
if [ ! -f "$WRAPPER" ]; then
  echo "error: receiver script not found: $WRAPPER" >&2
  exit 1
fi
key="$(grep -v '^#' "$PUBKEY" | grep -v '^[[:space:]]*$' | head -1)"
case "$key" in
  ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-*\ *) ;;
  *) echo "error: not an SSH public key: $PUBKEY" >&2; exit 1 ;;
esac

if ! id pq-lab-deploy >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /var/lib/pq-lab-deploy \
    --shell /bin/sh --comment "PQ LAB deploy (forced command only)" pq-lab-deploy
fi
install -d -m 0700 -o pq-lab-deploy -g pq-lab-deploy /var/lib/pq-lab-deploy/.ssh
install -m 0755 -o root -g root "$WRAPPER" /usr/local/sbin/pq-lab-deploy

# The forced command is the only thing this key can execute. `restrict`
# disables pty, forwarding, agent, X11 and user-rc; command= pins the action.
printf 'restrict,command="/usr/bin/sudo -n /usr/local/sbin/pq-lab-deploy" %s\n' "$key" \
  > /var/lib/pq-lab-deploy/.ssh/authorized_keys
chown pq-lab-deploy:pq-lab-deploy /var/lib/pq-lab-deploy/.ssh/authorized_keys
chmod 0600 /var/lib/pq-lab-deploy/.ssh/authorized_keys

cat >/etc/sudoers.d/pq-lab-deploy <<'SUDO'
Defaults:pq-lab-deploy !requiretty
pq-lab-deploy ALL=(root) NOPASSWD: /usr/local/sbin/pq-lab-deploy
SUDO
chmod 0440 /etc/sudoers.d/pq-lab-deploy
visudo -cf /etc/sudoers.d/pq-lab-deploy >/dev/null
echo "pq-lab-deploy user ready; forced command installed; default workflow user is pq-lab-deploy"
