#!/usr/bin/env bash
# Deploy pq-lab to the Hetzner VM. Run by the owner from the repository root:
#   lab/deploy/deploy.sh <root@host> <pq-lab-binary> <SHA256SUMS>
# No deploy keys exist in CI. The binary comes from the CI "Lab" workflow
# artifact (lab-v<semver> tag or main) and its checksum file is verified here
# and again on the server.
set -euo pipefail

HOST="${1:?usage: deploy.sh <root@host> <binary> <SHA256SUMS>}"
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

STAGE="/tmp/pq-lab-stage"
ssh "$HOST" "rm -rf $STAGE && mkdir -p $STAGE/roots"
scp "$BINARY" "$HOST:$STAGE/pq-lab"
scp "$ROOT/lab/hostnames.json" "$HOST:$STAGE/hostnames.json"
scp "$ROOT/lab/testca/roots/"*.pem "$HOST:$STAGE/roots/"
scp "$ROOT/lab/config.example.toml" "$HOST:$STAGE/config.example.toml"
scp "$ROOT/lab/deploy/provision.sh" "$HOST:$STAGE/provision.sh"
scp "$ROOT/lab/deploy/certbot-deploy.sh" "$HOST:$STAGE/certbot-deploy.sh"
scp "$ROOT/lab/deploy/issue-public-cert.sh" "$HOST:$STAGE/issue-public-cert.sh"
scp "$ROOT/lab/testca/issue-leaves.sh" "$HOST:$STAGE/issue-leaves.sh"
scp "$ROOT/lab/scripts/self-probe.py" "$HOST:$STAGE/self-probe.py"
scp "$ROOT/lab/scripts/self-probe.sh" "$HOST:$STAGE/self-probe.sh"
scp "$ROOT/lab/scripts/renew-leaves.sh" "$HOST:$STAGE/renew-leaves.sh"
scp "$ROOT/lab/deploy/"*.service "$ROOT/lab/deploy/"*.timer "$HOST:$STAGE/"

ssh "$HOST" "\
  echo '$sha  $STAGE/pq-lab' | sha256sum -c - && \
  chmod +x $STAGE/provision.sh && \
  $STAGE/provision.sh $STAGE && \
  rm -rf $STAGE"
echo "deployed to $HOST; if this was the first deploy, complete the steps in lab/RUNBOOK.md"
