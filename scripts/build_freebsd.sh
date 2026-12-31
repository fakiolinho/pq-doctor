#!/bin/sh
# Cross-compile pq-doctor for x86_64-unknown-freebsd on Linux, with clang and
# a FreeBSD sysroot (lib, usr/lib and usr/include from the release's
# base.txz). aws-lc-sys builds its C and assembly with the same clang.
#
# The sysroot is FreeBSD 14's, so the binary runs on FreeBSD 14 and newer
# (it needs FBSD_1.7 symbols from libc, which 14.0 introduced).
#
#   scripts/build_freebsd.sh            # → target/x86_64-unknown-freebsd/release/pq-doctor
#   PROFILE=debug scripts/build_freebsd.sh   # CI: compile check only
#
# Needs: rustup, clang, lld, llvm-ar, curl, xz. On Debian/Ubuntu:
#   apt-get install clang lld llvm xz-utils
set -eu
release=${FREEBSD_RELEASE:-14.4-RELEASE}
target=x86_64-unknown-freebsd
sysroot=${FREEBSD_SYSROOT:-${TMPDIR:-/tmp}/freebsd-sysroot-$release}

if [ ! -f "$sysroot/usr/include/stdio.h" ]; then
  mkdir -p "$sysroot"
  curl -sSfL --retry 5 "https://download.freebsd.org/releases/amd64/$release/base.txz" \
    | tar -xJf - -C "$sysroot" ./lib ./usr/lib ./usr/include 2>/dev/null
fi
rustup target add "$target" >/dev/null

ar=$(command -v llvm-ar || find /usr/bin -name "llvm-ar-*" 2>/dev/null | sort -V | tail -1)
wrapper_dir=$(mktemp -d)
cat > "$wrapper_dir/freebsd-cc" <<W
#!/bin/sh
exec clang --target=$target --sysroot=$sysroot -fuse-ld=lld "\$@"
W
chmod +x "$wrapper_dir/freebsd-cc"

export CC_x86_64_unknown_freebsd="$wrapper_dir/freebsd-cc"
export AR_x86_64_unknown_freebsd="$ar"
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER="$wrapper_dir/freebsd-cc"
profile=${PROFILE:-release}
case "$profile" in
  release)
    cargo build --release --locked -p pq-doctor --target "$target"
    binary="target/$target/release/pq-doctor"
    ;;
  debug)
    cargo build --locked -p pq-doctor --target "$target"
    binary="target/$target/debug/pq-doctor"
    ;;
  *)
    echo "PROFILE must be release or debug, not $profile" >&2
    exit 1
    ;;
esac
file "$binary" 2>/dev/null || true
