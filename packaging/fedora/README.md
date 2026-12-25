# Fedora and EPEL packaging

`pq-doctor.spec` builds the static Rust binary from the GitHub release tarball
plus a generated vendor crate tarball, installs the binary, shell completions
(bash, zsh, fish) and the man page, and runs a brief offline smoke test. It is
written for COPR and for local/mock builds on Fedora and EPEL 9/10.

Generate the two source files for a release (upload both to the Fedora
lookaside cache or COPR source storage; nothing generated is committed here):

```bash
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
curl -fsSL -o "/tmp/v${VERSION}.tar.gz" \
  "https://github.com/fakiolinho/pq-doctor/archive/refs/tags/v${VERSION}.tar.gz"
packaging/fedora/make-vendor-tarball.sh "/tmp/pq-doctor-${VERSION}-vendor.tar.gz"
```

Build, install and smoke-test locally in clean Fedora 43 and AlmaLinux 9
(EPEL-like) containers with:

```bash
packaging/fedora/test-rpm.sh
# or: IMAGES="fedora:43 almalinux:9" packaging/fedora/test-rpm.sh
```

The CI workflow `Packaging recipes` runs the same script on packaging changes.
The spec bundles crates through `Source1` so COPR and mock builds work without
network access. Official Fedora/EPEL package review usually expects unbundled
`rust2rpm` crate packages or an FPC bundling exception, and requires a Fedora
Account System account, a dist-git repository and a reviewer; those accounts
and the review submission are the remaining external steps.
