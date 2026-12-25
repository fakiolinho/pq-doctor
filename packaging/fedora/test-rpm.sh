#!/usr/bin/env bash
# Build, install and smoke-test packaging/fedora/pq-doctor.spec in clean
# Fedora and EPEL-like containers. Requires Docker and network access (the
# containers install their build toolchain and the source tag is downloaded).
#
#   packaging/fedora/test-rpm.sh
#   IMAGES="fedora:43 almalinux:9" packaging/fedora/test-rpm.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
VERSION=${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)}
IMAGES=${IMAGES:-"fedora:43 almalinux:9"}

die() { echo "test-rpm: $*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is required"
command -v cargo >/dev/null 2>&1 || die "cargo is required to generate the vendor tarball"

SPEC="$ROOT/packaging/fedora/pq-doctor.spec"
specver=$(sed -n 's/^Version:[[:space:]]*//p' "$SPEC" | head -1)
[ "$specver" = "$VERSION" ] || die "pq-doctor.spec Version $specver != Cargo.toml $VERSION"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pq-doctor-rpm.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
echo "test-rpm: fetching pq-doctor $VERSION source"
curl -fsSL --retry 5 --retry-delay 2 -o "$TMP/v$VERSION.tar.gz" \
  "https://github.com/fakiolinho/pq-doctor/archive/refs/tags/v$VERSION.tar.gz"
cp "$SPEC" "$TMP/pq-doctor.spec"
"$ROOT/packaging/fedora/make-vendor-tarball.sh" \
  "$TMP/pq-doctor-$VERSION-vendor.tar.gz" "$VERSION" >/dev/null

for image in $IMAGES; do
  echo "test-rpm: building and testing in $image"
  docker run --rm -v "$TMP:/work:ro" -e "VERSION=$VERSION" "$image" bash -euxc '
    if [ -r /etc/os-release ] && grep -q "^ID=\"\?almalinux" /etc/os-release; then
      dnf install -y -q epel-release || true
    fi
    dnf install -y -q rpm-build rpmdevtools cargo rust gcc gcc-c++ cmake make pkgconf-pkg-config perl tar gzip
    rpmdev-setuptree
    cp "/work/v${VERSION}.tar.gz" "/work/pq-doctor-${VERSION}-vendor.tar.gz" ~/rpmbuild/SOURCES/
    cp /work/pq-doctor.spec ~/rpmbuild/SPECS/
    rpmbuild -ba ~/rpmbuild/SPECS/pq-doctor.spec >/tmp/rpmbuild.log 2>&1 || { tail -100 /tmp/rpmbuild.log; exit 1; }
    rpm -ivh --nodeps ~/rpmbuild/RPMS/*/*.rpm
    /usr/bin/pq-doctor --version
    /usr/bin/pq-doctor --brief --offline >/dev/null
    test -s /usr/share/man/man1/pq-doctor.1.gz
    test -s /usr/share/bash-completion/completions/pq-doctor
    test -s /usr/share/zsh/site-functions/_pq-doctor
    test -s /usr/share/fish/vendor_completions.d/pq-doctor.fish
    rpm -ql pq-doctor | grep -qx /usr/share/man/man1/pq-doctor.1.gz
  '
  echo "test-rpm: ok — $image"
done
echo "test-rpm: ok — pq-doctor $VERSION RPM verified in $IMAGES"
