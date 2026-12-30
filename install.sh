#!/bin/sh
# Install pq-doctor from GitHub Releases.
#
#   curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
#
# Options (environment variables):
#   PQ_DOCTOR_VERSION   a version like 0.3.1 (default: the latest release)
#   PQ_DOCTOR_DIR       where to install (default: /usr/local/bin if writable
#                       or with sudo, otherwise ~/.local/bin)
#   PQ_DOCTOR_NO_EXTRAS set to 1 to skip the shell completions and man page
#                       (otherwise put under <dir>/../share when <dir> is a
#                       bin directory; best effort, never fails the install)
#
# The download is checked against the release's SHA256SUMS before anything is
# installed. Linux binaries are static, so this works on any distribution and
# inside containers (Alpine, distroless with a shell, ...).

set -eu

REPO="fakiolinho/pq-doctor"
quiet="${PQ_DOCTOR_INSTALL_QUIET:-0}"
case "$quiet" in 1|true|TRUE|yes|YES) quiet=1 ;; *) quiet=0 ;; esac

say() { printf 'pq-doctor: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "needs '$1'"; }

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -sSfL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$1" -O "$2"
    else
        die "needs curl or wget"
    fi
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | sed 's/.*= //'
    else
        die "needs sha256sum, shasum or openssl to verify the download"
    fi
}

os=$(uname -s)
arch=$(uname -m)
case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "no prebuilt binary for $arch; try: cargo install pq-doctor" ;;
esac
case "$os" in
    Linux) target="$arch-unknown-linux-musl" ;;
    Darwin) target="$arch-apple-darwin" ;;
    FreeBSD)
        [ "$arch" = x86_64 ] || die "no prebuilt binary for FreeBSD on $arch; try: cargo install pq-doctor"
        target="x86_64-unknown-freebsd"
        ;;
    *) die "no prebuilt binary for $os; try: cargo install pq-doctor" ;;
esac

if [ -n "${PQ_DOCTOR_VERSION:-}" ]; then
    base="https://github.com/$REPO/releases/download/v${PQ_DOCTOR_VERSION#v}"
else
    base="https://github.com/$REPO/releases/latest/download"
fi
file="pq-doctor-$target.tar.gz"

need tar
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading $file"
download "$base/$file" "$tmp/$file" || die "download failed: $base/$file"
download "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

want=$(grep " $file\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
[ -n "$want" ] || die "$file is not listed in SHA256SUMS"
got=$(sha256 "$tmp/$file")
[ "$want" = "$got" ] || die "checksum mismatch for $file (expected $want, got $got)"
say "checksum verified"

# The whole archive: the binary, plus completions/ and man/ (releases after 0.9.0).
tar -xzf "$tmp/$file" -C "$tmp"

dir="${PQ_DOCTOR_DIR:-}"
sudo=""
if [ -z "$dir" ]; then
    if [ -w /usr/local/bin ]; then
        dir=/usr/local/bin
    elif command -v sudo >/dev/null 2>&1 && { sudo -n true 2>/dev/null || (: </dev/tty) 2>/dev/null; }; then
        # sudo asks for a password on the terminal even under `curl | sh`.
        dir=/usr/local/bin
        sudo=sudo
    else
        dir="$HOME/.local/bin"
    fi
fi
mkdir -p "$dir" 2>/dev/null || $sudo mkdir -p "$dir"
$sudo install -m 0755 "$tmp/pq-doctor" "$dir/pq-doctor"

say "installed $("$dir/pq-doctor" --version) to $dir/pq-doctor"

# Shell completions and the man page under the same prefix (bin/ -> share/),
# where bash-completion, zsh, fish and man look for /usr/local and ~/.local.
# Best effort and quiet: nothing here fails the install.
put() { # put <file> <dir> <name>
    { [ -d "$2" ] || mkdir -p "$2" 2>/dev/null || $sudo mkdir -p "$2" 2>/dev/null; } &&
        { install -m 0644 "$1" "$2/$3" 2>/dev/null || $sudo install -m 0644 "$1" "$2/$3" 2>/dev/null; }
}
if [ "${PQ_DOCTOR_NO_EXTRAS:-0}" != 1 ] && [ -d "$tmp/completions" ] && [ "$(basename "$dir")" = bin ]; then
    share="$(dirname "$dir")/share"
    got=""
    put "$tmp/completions/pq-doctor.bash" "$share/bash-completion/completions" pq-doctor && got="$got bash"
    put "$tmp/completions/pq-doctor.zsh" "$share/zsh/site-functions" _pq-doctor && got="$got zsh"
    put "$tmp/completions/pq-doctor.fish" "$share/fish/vendor_completions.d" pq-doctor.fish && got="$got fish"
    put "$tmp/man/pq-doctor.1" "$share/man/man1" pq-doctor.1 && got="$got man"
    if [ -n "$got" ]; then say "shell completions and man page (${got# }) in $share"; fi
fi
if [ "$quiet" != 1 ]; then
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) say "note: $dir is not on your PATH" ;;
    esac
    say "next: pq-doctor scan   (then: pq-doctor heal)"
fi
