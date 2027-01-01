#!/usr/bin/env bash
# Shared deploy bundle commands for the release workflow and the deploy-path CI test.
set -euo pipefail

select_pq_lab_hash() {
  local sums="$1"
  local count hash
  count="$(awk '$2=="pq-lab-linux-x86_64"{n++} END{print n+0}' "$sums")"
  hash="$(awk '$2=="pq-lab-linux-x86_64"{print $1}' "$sums")"
  if [ "$count" -ne 1 ] || ! printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "error: expected exactly one 64-character pq-lab-linux-x86_64 hash in $sums, got count=$count hash='${hash}'" >&2
    exit 1
  fi
  printf '%s\n' "$hash"
}

cmd="${1:-}"
case "$cmd" in
  hash)
    select_pq_lab_hash "${2:?usage: deploy_bundle.sh hash SHA256SUMS}"
    ;;
  bundle)
    DIST="${2:?dist dir}"; STAGE="${3:?stage dir}"; OUT="${4:?output tgz}"
    hash="$(select_pq_lab_hash "$DIST/SHA256SUMS")"
    (cd "$DIST" && sha256sum -c SHA256SUMS)
    mkdir -p "$STAGE"
    install -m 0755 "$DIST/pq-lab-linux-x86_64" "$STAGE/pq-lab"
    printf '%s  pq-lab\n' "$hash" > "$STAGE/SHA256SUMS"
    cp lab/hostnames.json lab/config.example.toml "$STAGE/"
    mkdir -p "$STAGE/roots"
    cp lab/testca/roots/*.pem "$STAGE/roots/"
    cp lab/deploy/provision.sh lab/deploy/certbot-deploy.sh \
       lab/deploy/issue-public-cert.sh "$STAGE/"
    cp lab/testca/issue-leaves.sh "$STAGE/"
    cp lab/scripts/self-probe.py lab/scripts/self-probe.sh \
       lab/scripts/renew-leaves.sh "$STAGE/"
    cp lab/deploy/*.service lab/deploy/*.timer "$STAGE/"
    if [ -e "$STAGE/pq-doctor" ] || [ -e "$STAGE/pq-doctor-linux-x86_64" ]; then
      echo "error: pq-doctor must not be in the deploy bundle" >&2
      exit 1
    fi
    COPYFILE_DISABLE=1 tar -czf "$OUT" -C "$STAGE" .
    ;;
  verify)
    BUNDLE="${2:?bundle}"; STAGE="${3:?stage dir}"
    mkdir -p "$STAGE"
    tar -xzf "$BUNDLE" -C "$STAGE" --no-same-owner --no-same-permissions
    (cd "$STAGE" && sha256sum -c SHA256SUMS)
    ;;
  *)
    echo "usage: $0 hash SHA256SUMS | bundle DIST STAGE OUT | verify BUNDLE STAGE" >&2
    exit 2
    ;;
esac
