# Installation

pq-doctor is a single binary with no runtime dependencies. Pick whichever install suits the machine.

## Quick install

=== "Linux / macOS (script)"

    ```bash
    curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
    ```

    Picks the right binary, verifies it against `SHA256SUMS`, and installs to `/usr/local/bin` (with sudo if needed) or `~/.local/bin`, with [shell completions and the man page](#shell-completions-and-man-page) under the matching `share/`. Pin a version with `PQ_DOCTOR_VERSION=0.60.0` (`curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | PQ_DOCTOR_VERSION=0.60.0 sh`), choose the directory with `PQ_DOCTOR_DIR`, or skip the completions and man page with `PQ_DOCTOR_NO_EXTRAS=1`. [Read the script](https://github.com/fakiolinho/pq-doctor/blob/main/install.sh) first if you like; it's short.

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
    curl -1sLf 'https://dl.cloudsmith.io/public/fakiolinho/pq-doctor/setup.deb.sh' | sudo -E bash
    sudo apt-get install pq-doctor
    ```

    Signed apt repository, x86_64 and arm64. `sudo apt-get upgrade` picks up new releases. See [Packages](#packages) for direct downloads without adding the repository.

=== "RHEL / Fedora / Rocky"

    ```bash
    curl -1sLf 'https://dl.cloudsmith.io/public/fakiolinho/pq-doctor/setup.rpm.sh' | sudo -E bash
    sudo dnf install pq-doctor
    ```

    Signed dnf repository, x86_64 and aarch64. `sudo dnf upgrade pq-doctor` picks up new releases. See [Packages](#packages) for direct downloads without adding the repository.

=== "Fedora (COPR)"

    ```bash
    sudo dnf copr enable fakiolinho/pq-doctor
    sudo dnf install pq-doctor
    ```

    Native Fedora COPR repository, x86_64 and aarch64 (Fedora 43 and 44 builds). `sudo dnf upgrade pq-doctor` picks up new builds. The in-repo source spec for Fedora/EPEL-style builds is in `packaging/fedora/`.

=== "openSUSE (OBS)"

    ```bash
    # openSUSE Tumbleweed:
    sudo zypper addrepo https://download.opensuse.org/repositories/home:/fakiolinho:/pq-doctor/openSUSE_Tumbleweed/home:fakiolinho:pq-doctor.repo
    # or openSUSE Leap 16.0:
    sudo zypper addrepo https://download.opensuse.org/repositories/home:/fakiolinho:/pq-doctor/openSUSE_Leap_16.0/home:fakiolinho:pq-doctor.repo

    sudo zypper --gpg-auto-import-keys refresh
    sudo zypper install pq-doctor
    ```

    Native openSUSE Build Service repository, x86_64 and aarch64, for Tumbleweed and Leap 16.0. `sudo zypper update pq-doctor` picks up new builds.

=== "FreeBSD"

    ```bash
    fetch https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor-x86_64-unknown-freebsd.tar.gz
    tar -xzf pq-doctor-x86_64-unknown-freebsd.tar.gz && sudo install -m 755 pq-doctor /usr/local/bin/
    ```

    amd64, FreeBSD 14 and newer, from 0.14.0. The install script picks it too. On OpenBSD, [build from source](../platforms/bsd.md#no-openbsd-binary-build-from-source).

=== "Rust (cargo)"

    ```bash
    cargo binstall pq-doctor   # downloads the release binary, seconds
    cargo install pq-doctor    # compiles from source (needs a C compiler)
    ```

## From crates.io

```bash
cargo install pq-doctor
```

Needs Rust 1.89+ and a C compiler, because the TLS library (aws-lc-rs) builds from C.

## Packages

Every release has `.deb` and `.rpm` packages for x86_64 and arm64. They install `/usr/bin/pq-doctor`, shell completions (bash, zsh, fish), the man page and docs, with no dependencies, since the binary is static.

| Distribution | Files in each release |
|---|---|
| Debian, Ubuntu | `pq-doctor_<version>_amd64.deb`, `pq-doctor_<version>_arm64.deb` |
| RHEL, Rocky, Alma, Fedora, Amazon Linux | `pq-doctor-<version>-1.x86_64.rpm`, `pq-doctor-<version>-1.aarch64.rpm` |

For a stable "latest" link without the version number, each release also carries `pq-doctor_amd64.deb`, `pq-doctor_arm64.deb`, `pq-doctor.x86_64.rpm` and `pq-doctor.aarch64.rpm`.

The apt and dnf repositories are hosted on Cloudsmith and signed; the setup commands above install the repository key and configuration, then `apt-get` or `dnf` handles upgrades. Fedora also has a native COPR repository (`sudo dnf copr enable fakiolinho/pq-doctor`), and openSUSE has an OBS repository for Tumbleweed and Leap 16.0 (x86_64 and aarch64).

A direct `.deb` or `.rpm` download isn't GPG-signed. Its checksum is in `SHA256SUMS`, and it carries build provenance (`gh attestation verify`); `apt install ./file.deb` and `dnf install ./file.rpm` accept it as a local package.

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
| FreeBSD 14+ amd64 | `pq-doctor-x86_64-unknown-freebsd.tar.gz` (from 0.14.0) |

The Linux binaries are fully static, so they run on any distro (Ubuntu, Debian, RHEL, Amazon Linux, SUSE, Arch, Alpine, Wolfi) and inside distroless images. The FreeBSD binary links only FreeBSD's libc and runs on 14.x and 15.x. There's no OpenBSD binary: [build from source](../platforms/bsd.md#no-openbsd-binary-build-from-source) there. Each archive also holds `completions/` (bash, zsh, fish, PowerShell) and `man/pq-doctor.1`; see [Shell completions and man page](#shell-completions-and-man-page).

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

The image is about 3 MB to download (compressed): a static binary on distroless, non-root, with `k8s` as the default command. It's signed with cosign and carries an SBOM (see [Verify a download](verify.md)). To audit containers, run `pq-doctor docker` on the host (see [Docker](../guides/docker.md)). To add pq-doctor to your own images:

```dockerfile
COPY --from=ghcr.io/fakiolinho/pq-doctor:latest /usr/local/bin/pq-doctor /usr/local/bin/pq-doctor
```

## Helm chart (Kubernetes)

`pq-doctor k8s` as a weekly CronJob with read-only RBAC (or namespaced, OpenShift, service-mesh and node DaemonSet modes), from the OCI chart on ghcr.io, signed with cosign:

```bash
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.60.0 -n pq-doctor --create-namespace
```

The chart's version is the pq-doctor release it installs. See [Kubernetes](../guides/kubernetes.md#install-with-helm) for the modes, pushing reports to a fleet server and verifying the chart.

## From source

```bash
git clone https://github.com/fakiolinho/pq-doctor && cd pq-doctor
cargo build --release
./target/release/pq-doctor --version
```

## Shell completions and man page

Tab completion for commands, options and their values (`--color <TAB>`, `completions <TAB>`), and `man pq-doctor`. Both are generated from the CLI itself, so they always match the installed version.

| Installed with | Completions | Man page |
|---|---|---|
| Homebrew | bash, zsh, fish: automatic (with Homebrew's [shell completion setup](https://docs.brew.sh/Shell-Completion)) | automatic |
| `.deb` / `.rpm` | bash, zsh, fish: automatic | automatic |
| `install.sh` | bash, zsh, fish under `<prefix>/share` (`/usr/local` or `~/.local`) | `<prefix>/share/man/man1` |
| install.ps1, winget, Scoop | PowerShell: one line in your profile (below) | not on Windows |
| cargo, release archive, from source | set up by hand (below) | set up by hand (below) |

bash needs the bash-completion package (most Linux distributions have it; on macOS, `brew install bash-completion@2`). For zsh, `~/.local/share` isn't on the default `fpath`, so after a `~/.local` install, add the directory as shown below. Open a new shell after any of these.

To set them up by hand, write each file where your shell looks, from the binary you have:

=== "bash"

    ```bash
    mkdir -p ~/.local/share/bash-completion/completions
    pq-doctor completions bash > ~/.local/share/bash-completion/completions/pq-doctor
    ```

=== "zsh"

    ```zsh
    mkdir -p ~/.zfunc
    pq-doctor completions zsh > ~/.zfunc/_pq-doctor
    # in ~/.zshrc, before compinit:
    fpath=(~/.zfunc $fpath)
    autoload -Uz compinit && compinit
    ```

=== "fish"

    ```fish
    mkdir -p ~/.config/fish/completions
    pq-doctor completions fish > ~/.config/fish/completions/pq-doctor.fish
    ```

=== "PowerShell"

    ```powershell
    # adds one line to your profile; run once
    Add-Content -Path $PROFILE -Value 'pq-doctor completions powershell | Out-String | Invoke-Expression'
    ```

    If `$PROFILE` doesn't exist yet, create it first with `New-Item -Force -ItemType File $PROFILE`.

=== "man page"

    ```bash
    mkdir -p ~/.local/share/man/man1
    pq-doctor man > ~/.local/share/man/man1/pq-doctor.1
    man pq-doctor
    ```

    `man` finds `~/.local/share/man` when `~/.local/bin` is on your `PATH`; otherwise add it to `MANPATH`. To read the page without installing it: `pq-doctor man | man -l -` on Linux, `pq-doctor man > /tmp/pq-doctor.1 && man /tmp/pq-doctor.1` on macOS.

From a release archive, the same files are in `completions/` and `man/`: copy them to the places above (the zsh file is installed as `_pq-doctor`).

## Check it works

```bash
pq-doctor --version
pq-doctor probe cloudflare.com
```

Run it as an ordinary user: no command needs root, and by default nothing but the targets you name is contacted. Before approving it for a locked-down environment, see [Security, network and privileges](../reference/security.md), or run any command with `--plan` to see what it would read and connect to.

`cloudflare.com` negotiates `X25519MLKEM768`, so that row should be PQ ready.
