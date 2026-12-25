#!/usr/bin/env bash
# Create the vendored crate tarball (Source1) for packaging/fedora/pq-doctor.spec.
# Usage: packaging/fedora/make-vendor-tarball.sh OUT.tar.gz [VERSION]
set -euo pipefail
out=${1:?usage: make-vendor-tarball.sh OUT.tar.gz [VERSION]}
root=${PQ_DOCTOR_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)}
version=${2:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pq-doctor-vendor.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
(cd "$root" && cargo vendor --locked "$tmp/vendor" >/dev/null)
tar -C "$tmp" -czf "$out" vendor
echo "make-vendor-tarball: wrote $out for pq-doctor $version"
