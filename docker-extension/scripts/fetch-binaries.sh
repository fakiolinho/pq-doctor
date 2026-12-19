#!/bin/sh
# Download the pq-doctor release binaries into host/bin/ for the Docker
# Desktop extension image. Usage:
#
#   docker-extension/scripts/fetch-binaries.sh [VERSION]
#
# VERSION defaults to PQ_DOCTOR_VERSION, then the version in Cargo.toml.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ext=$(CDPATH= cd -- "$here/.." && pwd)
root=$(CDPATH= cd -- "$ext/.." && pwd)
version=${1:-${PQ_DOCTOR_VERSION:-}}
if [ -z "$version" ]; then
  version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
fi
version=${version#v}
if [ -z "$version" ]; then
  echo "could not determine pq-doctor version" >&2
  exit 1
fi

base="https://github.com/fakiolinho/pq-doctor/releases/download/v${version}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
out="$ext/host/bin"
mkdir -p "$out/darwin" "$out/linux" "$out/windows"

fetch_tar() {
  triple=$1
  dest=$2
  archive="$tmp/pq-doctor-${triple}.tar.gz"
  echo "  ${triple}"
  curl -fsSL -o "$archive" "${base}/pq-doctor-${triple}.tar.gz"
  dir="$tmp/${triple}"
  mkdir -p "$dir"
  tar -xzf "$archive" -C "$dir"
  cp "$dir/pq-doctor" "$out/$dest"
  chmod 0755 "$out/$dest"
}

fetch_zip() {
  triple=$1
  dest=$2
  archive="$tmp/pq-doctor-${triple}.zip"
  echo "  ${triple}"
  curl -fsSL -o "$archive" "${base}/pq-doctor-${triple}.zip"
  dir="$tmp/${triple}"
  mkdir -p "$dir"
  if command -v unzip >/dev/null 2>&1; then
    unzip -qo "$archive" -d "$dir"
  else
    python3 -m zipfile -e "$archive" "$dir"
  fi
  cp "$dir/pq-doctor.exe" "$out/$dest"
  chmod 0755 "$out/$dest"
}

echo "Downloading pq-doctor ${version} binaries"
fetch_tar aarch64-apple-darwin darwin/pq-doctor-arm64
fetch_tar x86_64-apple-darwin darwin/pq-doctor-x86_64
fetch_tar aarch64-unknown-linux-musl linux/pq-doctor-aarch64
fetch_tar x86_64-unknown-linux-musl linux/pq-doctor-x86_64
fetch_zip aarch64-pc-windows-msvc windows/pq-doctor-aarch64.exe
fetch_zip x86_64-pc-windows-msvc windows/pq-doctor-x86_64.exe
echo "Done: $out"
