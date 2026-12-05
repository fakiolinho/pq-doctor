# Installation

pq-doctor is a single binary with no runtime dependencies. Pick whichever install suits the machine.

## From crates.io

```bash
cargo install pq-doctor
```

Needs Rust 1.85+ and a C compiler, because the TLS library (aws-lc-rs) builds from C.

## Prebuilt binaries

Every [release](https://github.com/fakiolinho/pq-doctor/releases) has binaries, a `SHA256SUMS` file and build provenance:

| Platform | File |
|---|---|
| Linux x86_64 (static, any distro) | `pq-doctor-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, any distro) | `pq-doctor-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `pq-doctor-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `pq-doctor-x86_64-apple-darwin.tar.gz` |

The Linux binaries are fully static, so they run on Ubuntu, Debian, RHEL, Alpine and inside distroless images.

```bash
curl -sSfLO https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor-x86_64-unknown-linux-musl.tar.gz
curl -sSfLO https://github.com/fakiolinho/pq-doctor/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf pq-doctor-x86_64-unknown-linux-musl.tar.gz
sudo install pq-doctor /usr/local/bin/
```

To check the build provenance (that the binary was built by this repository's release workflow), use the GitHub CLI:

```bash
gh attestation verify pq-doctor-x86_64-unknown-linux-musl.tar.gz --repo fakiolinho/pq-doctor
```

## Container image

For `probe` and `k8s`, on linux/amd64 and linux/arm64:

```bash
docker run --rm ghcr.io/fakiolinho/pq-doctor:latest probe example.com
```

The image is distroless and runs as non-root. Its default command is `k8s`. The host audit is meant to run on the host itself, so use the binary for that.

## From source

```bash
git clone https://github.com/fakiolinho/pq-doctor && cd pq-doctor
cargo build --release
./target/release/pq-doctor --version
```

## Check it works

```bash
pq-doctor --version
pq-doctor probe cloudflare.com
```

`cloudflare.com` negotiates `X25519MLKEM768`, so that row should be post-quantum.
