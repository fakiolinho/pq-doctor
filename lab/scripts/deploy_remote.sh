#!/usr/bin/env bash
# Runs on the lab server (or in the deploy-path CI container).
# The bundle checksum is verified BEFORE any backup directory is created.
set -euo pipefail
COMMIT="${COMMIT:?missing commit}"
BACKUP="${DEPLOY_BACKUP:-/var/lib/pq-lab/deploy-backup}"
BUNDLE="${DEPLOY_BUNDLE:-/tmp/pq-lab-bundle.tgz}"
SCRIPT_DIR="${DEPLOY_SCRIPT_DIR:-}"
if [ -n "$SCRIPT_DIR" ]; then
  case "$SCRIPT_DIR" in
    /tmp/pq-lab-deploy.*) ;;
    *)
      echo "error: DEPLOY_SCRIPT_DIR must match /tmp/pq-lab-deploy.* (got '$SCRIPT_DIR')" >&2
      exit 1
      ;;
  esac
  case "${SCRIPT_DIR#/tmp/pq-lab-deploy.}" in
    ""|*/*|*..*)
      echo "error: DEPLOY_SCRIPT_DIR must be a single /tmp/pq-lab-deploy.* directory (got '$SCRIPT_DIR')" >&2
      exit 1
      ;;
  esac
fi
STAGE="$(mktemp -d /tmp/pq-lab-stage.XXXXXX)"
cleanup() {
  rm -rf "$STAGE"
  if [ -n "$SCRIPT_DIR" ]; then rm -rf "$SCRIPT_DIR"; fi
  if [ "${DEPLOY_KEEP_BUNDLE:-0}" != "1" ]; then rm -f "$BUNDLE"; fi
}
trap cleanup EXIT

if [ -e "$BACKUP" ]; then
  echo "error: $BACKUP exists: a previous deploy was never verified; recover manually (see lab/RUNBOOK.md) before deploying" >&2
  exit 1
fi
bash "${DEPLOY_BUNDLE_SCRIPT:-lab/scripts/deploy_bundle.sh}" verify "$BUNDLE" "$STAGE"
if [ "${DEPLOY_VERIFY_ONLY:-0}" = "1" ]; then
  echo "bundle checksum verified; no backup created"
  exit 0
fi

# Reissue check happens before any backup folder exists.
bits="$(openssl x509 -in /etc/pq-lab/public/fullchain.pem -noout -text | awk '/Public-Key:/ {gsub(/[()]/,"",$2); print $2; exit}')"
if [ "${bits:-0}" -lt 384 ]; then
  echo "reissuing public certificate on P-384 (current key: ${bits:-unknown} bits)"
  if ! bash "$STAGE/issue-public-cert.sh"; then
    echo "public certificate reissue failed" >&2
    exit 1
  fi
fi

# Only now, immediately before copying the old files, create the backup.
if [ -e "$BACKUP" ]; then
  echo "error: $BACKUP exists: a previous deploy was never verified; recover manually (see lab/RUNBOOK.md) before deploying" >&2
  exit 1
fi
mkdir -p "$BACKUP"
cp -a /usr/local/bin/pq-lab "$BACKUP/pq-lab"
cp -a /etc/pq-lab/hostnames.json "$BACKUP/hostnames.json"
cp -a /etc/pq-lab/roots "$BACKUP/roots"
rollback() {
  echo "deploy verification failed; restoring previous pq-lab" >&2
  install -m 0755 -o root -g root "$BACKUP/pq-lab" /usr/local/bin/pq-lab
  install -m 0644 -o root -g root "$BACKUP/hostnames.json" /etc/pq-lab/hostnames.json
  rm -rf /etc/pq-lab/roots
  cp -a "$BACKUP/roots" /etc/pq-lab/roots
  systemctl restart pq-lab.service || true
  rm -rf "$BACKUP"
}
if ! bash "$STAGE/provision.sh" "$STAGE"; then
  rollback
  exit 1
fi
BASE_DOMAIN="$(sed -n 's/^base_domain[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' /etc/pq-lab/config.toml | head -1)"
ok=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 5 --resolve "$BASE_DOMAIN:443:127.0.0.1" "https://$BASE_DOMAIN/readyz" 2>/dev/null \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ready") is True' 2>/dev/null \
    && curl -fsS --max-time 5 --resolve "$BASE_DOMAIN:443:127.0.0.1" "https://$BASE_DOMAIN/version" 2>/dev/null \
      | COMMIT="$COMMIT" python3 -c 'import json,os,sys; d=json.load(sys.stdin); assert d.get("commit")==os.environ["COMMIT"], d' 2>/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
if [ "$ok" -ne 1 ]; then
  rollback
  exit 1
fi
echo "deployed main $COMMIT; /readyz ready and /version commit matches; backup kept for live verification"
