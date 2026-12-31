#!/usr/bin/env bash
# Deploy pq-lab to the Hetzner VM. Run by the owner or by the Deploy Lab
# GitHub workflow:
#   lab/deploy/deploy.sh <pq-lab-deploy@host> <pq-lab-linux-x86_64> <SHA256SUMS>
#
# The SSH key on the server is a forced-command key: the only thing it can run
# is /usr/local/sbin/pq-lab-deploy (as root via sudo). This script streams one
# tar bundle over that single SSH connection; no scp and no shell are used.
set -euo pipefail

HOST="${1:?usage: deploy.sh <user@host> <binary> <SHA256SUMS>}"
BINARY="${2:?missing binary}"
SUMS="${3:?missing SHA256SUMS}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if [ ! -f "$BINARY" ] || [ ! -f "$SUMS" ]; then
  echo "error: binary or checksum file not found" >&2
  exit 1
fi
asset="$(basename "$BINARY")"
expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1; exit}' "$SUMS")"
if [ -z "$expected" ]; then
  echo "error: no checksum for $asset in $SUMS" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha="$(sha256sum "$BINARY" | awk '{print $1}')"
else
  sha="$(shasum -a 256 "$BINARY" | awk '{print $1}')"
fi
if [ "$sha" != "$expected" ]; then
  echo "error: SHA256SUMS mismatch for $asset" >&2
  exit 1
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/pq-lab-deploy.XXXXXX")"
BUNDLE="$(mktemp "${TMPDIR:-/tmp}/pq-lab-bundle.XXXXXX")"
cleanup() { rm -rf "$STAGE" "$BUNDLE"; }
trap cleanup EXIT

install -m 0755 "$BINARY" "$STAGE/pq-lab"
printf '%s  pq-lab\n' "$sha" > "$STAGE/SHA256SUMS"
cp "$ROOT/lab/hostnames.json" "$STAGE/hostnames.json"
cp "$ROOT/lab/config.example.toml" "$STAGE/config.example.toml"
install -d "$STAGE/roots"
cp "$ROOT/lab/testca/roots/"*.pem "$STAGE/roots/"
cp "$ROOT/lab/deploy/provision.sh" "$ROOT/lab/deploy/certbot-deploy.sh" \
   "$ROOT/lab/deploy/issue-public-cert.sh" "$ROOT/lab/deploy/pq-lab-deploy" \
   "$ROOT/lab/deploy/setup-deploy-user.sh" "$STAGE/"
cp "$ROOT/lab/testca/issue-leaves.sh" "$STAGE/issue-leaves.sh"
cp "$ROOT/lab/scripts/self-probe.py" "$ROOT/lab/scripts/self-probe.sh" \
   "$ROOT/lab/scripts/renew-leaves.sh" "$STAGE/"
cp "$ROOT/lab/deploy/"*.service "$ROOT/lab/deploy/"*.timer "$STAGE/"
COPYFILE_DISABLE=1 tar -czf "$BUNDLE" -C "$STAGE" .

# Forced command overrides the requested command for pq-lab-deploy keys; a
# root/manual run executes the same installed receiver directly.
ssh -o BatchMode=yes "$HOST" '/usr/local/sbin/pq-lab-deploy' < "$BUNDLE"
echo "deployed $asset ($sha) to $HOST"
