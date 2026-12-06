# Installation

pq-doctor is a single binary with no runtime dependencies. Pick whichever install suits the machine.

## Quick install

=== "Linux / macOS (script)"

    ```bash
    curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
    ```

    Picks the right binary, verifies it against `SHA256SUMS`, and installs to `/usr/local/bin` (with sudo if needed) or `~/.local/bin`. Pin a version with `PQ_DOCTOR_VERSION=0.6.0`, or choose the directory with `PQ_DOCTOR_DIR`. [Read the script](https://github.com/fakiolinho/pq-doctor/blob/main/install.sh) first if you like; it's short.

=== "Windows (PowerShell)"

    ```powershell
    irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex
    ```

    Picks x64 or ARM64, verifies the download against `SHA256SUMS`, installs to `%LOCALAPPDATA%\pq-doctor\bin` and adds it to your user PATH (open a new terminal afterwards). [Read the script](https://github.com/fakiolinho/pq-doctor/blob/main/install.ps1) first if you like.

=== "winget (Windows)"

    ```powershell
    winget install fakiolinho.pq-doctor
    ```

    x64 and ARM64. `winget upgrade fakiolinho.pq-doctor` picks up new releases once Microsoft's review publishes them, usually within a day or two.

    If winget answers "No package found", the first listing is still in [Microsoft's review](https://github.com/microsoft/winget-pkgs/pull/498206): use Scoop or `install.ps1` until it's published.

=== "Scoop (Windows)"

    ```powershell
    scoop bucket add fakiolinho https://github.com/fakiolinho/scoop-bucket
    scoop install fakiolinho/pq-doctor
    ```

    x64 and ARM64. `scoop update pq-doctor` picks up new releases; the bucket follows each release within a few hours, checked against `SHA256SUMS`.

=== "Homebrew"

    ```bash
    brew install fakiolinho/tap/pq-doctor
    ```

    macOS (Apple silicon and Intel) and Homebrew on Linux. `brew upgrade` picks up new releases.

=== "Debian / Ubuntu"

    ```bash
    curl -sSfLO https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor_amd64.deb
    sudo apt install ./pq-doctor_amd64.deb
    ```

    Use `arm64` instead of `amd64` on ARM servers. See [Packages](#packages) for exact file names.

=== "RHEL / Fedora / Rocky"

    ```bash
    sudo dnf install https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor.x86_64.rpm
    ```

    Use `aarch64` instead of `x86_64` on ARM servers.

=== "Rust (cargo)"

    ```bash
    cargo binstall pq-doctor   # downloads the release binary, seconds
    cargo install pq-doctor    # compiles from source (needs a C compiler)
    ```

## From crates.io

```bash
cargo install pq-doctor
```

Needs Rust 1.85+ and a C compiler, because the TLS library (aws-lc-rs) builds from C.

## Packages

Every release has `.deb` and `.rpm` packages for x86_64 and arm64. They install `/usr/bin/pq-doctor` plus docs, with no dependencies, since the binary is static.

| Distribution | Files in each release |
|---|---|
| Debian, Ubuntu | `pq-doctor_<version>_amd64.deb`, `pq-doctor_<version>_arm64.deb` |
| RHEL, Rocky, Alma, Fedora, Amazon Linux | `pq-doctor-<version>-1.x86_64.rpm`, `pq-doctor-<version>-1.aarch64.rpm` |

For a stable "latest" link without the version number, each release also carries `pq-doctor_amd64.deb`, `pq-doctor_arm64.deb`, `pq-doctor.x86_64.rpm` and `pq-doctor.aarch64.rpm`.

The packages aren't GPG-signed yet. Their checksums are in `SHA256SUMS` and they carry build provenance (`gh attestation verify`). `apt install ./file.deb` and `dnf install ./file.rpm` accept them as they are.

## Prebuilt binaries

Every [release](https://github.com/fakiolinho/pq-doctor/releases) has binaries, a `SHA256SUMS` file and build provenance:

| Platform | File |
|---|---|
| Linux x86_64 (static, any distro) | `pq-doctor-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, any distro) | `pq-doctor-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `pq-doctor-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `pq-doctor-x86_64-apple-darwin.tar.gz` |
| Windows x64 | `pq-doctor-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `pq-doctor-aarch64-pc-windows-msvc.zip` |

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

The image is about 6 MB: a static binary on distroless, non-root, with `k8s` as the default command. It's signed with cosign and carries an SBOM (see [Verify a download](verify.md)). To audit containers, run `pq-doctor docker` on the host (see [Docker](../guides/docker.md)). To add pq-doctor to your own images:

```dockerfile
COPY --from=ghcr.io/fakiolinho/pq-doctor:latest /usr/local/bin/pq-doctor /usr/local/bin/pq-doctor
```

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
