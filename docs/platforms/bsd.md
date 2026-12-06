# FreeBSD and OpenBSD

```bash
pq-doctor scan
```

The audit is the same as on [Linux servers](linux.md): the system TLS library decides most rows, and the **System OpenSSL** row asks the library to use `X25519MLKEM768` rather than trusting its version. What differs is where that library comes from and how `heal` tells you to update it.

## FreeBSD

FreeBSD has two OpenSSLs: the one in the **base system** (`/usr/bin/openssl`, `/usr/lib/libssl.so`) and the one in **ports** (`security/openssl`, `pkg install openssl`, under `/usr/local`). Packages from the official repository, nginx and curl included, link the base one, so the base version is what decides.

| Release | Base OpenSSL | Base OpenSSH | What `heal` suggests |
|---|---|---|---|
| FreeBSD 14.x | 3.0: no ML-KEM | 10.0 | Upgrade to FreeBSD 15: `sudo freebsd-update -r 15.1-RELEASE upgrade`, `sudo freebsd-update install`, reboot, run `install` again, then `sudo pkg upgrade` |
| FreeBSD 15.x | 3.5 | 10.0 | `sudo freebsd-update fetch install` and `sudo pkg upgrade` keep it current |

`pkg install openssl` gives you OpenSSL 3.5 under `/usr/local`, but it doesn't change what repository packages link: on 14.x, only software you build against it (ports with `DEFAULT_VERSIONS+=ssl=openssl`) uses it.

Services restart the FreeBSD way in the plan: `sudo service nginx reload`, `sudo service sshd reload`.

pq-doctor reads the release from `/etc/os-release`, which FreeBSD generates at boot, and falls back to `uname -r` where it's missing (some jails and OCI images).

Sources: [FreeBSD 15.0 release notes](https://www.freebsd.org/releases/15.0R/relnotes/) (OpenSSL 3.5 in base); the versions in `crypto/openssl` and `crypto/openssh` on the `stable/14` and `releng/15.0` branches of [freebsd-src](https://github.com/freebsd/freebsd-src); [security/openssl](https://github.com/freebsd/freebsd-ports/tree/main/security/openssl) in ports.

### The FreeBSD binary

Each release has `pq-doctor-x86_64-unknown-freebsd.tar.gz`, for FreeBSD 14 and newer on amd64:

```bash
fetch https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor-x86_64-unknown-freebsd.tar.gz
tar -xzf pq-doctor-x86_64-unknown-freebsd.tar.gz
sudo install -m 755 pq-doctor /usr/local/bin/
```

`install.sh` picks it on FreeBSD too. It's cross-compiled on Linux against a FreeBSD 14 sysroot (`scripts/build_freebsd.sh`) and tested on FreeBSD 14.4 and 15.1 before each release. On other architectures, build it from source: `pkg install rust` and then `cargo install pq-doctor`.

## OpenBSD

OpenBSD ships **LibreSSL**, not OpenSSL. LibreSSL took ML-KEM in stages:

| LibreSSL | ML-KEM in TLS? | pq-doctor's verdict |
|---|---|---|
| 4.1 and older | No (4.1 imported ML-KEM internally) | not PQ ready |
| 4.2 | No (a public ML-KEM API, not used by TLS yet) | not PQ ready |
| 4.3 and newer | Yes: libssl offers `X25519MLKEM768` first, as client and server, in TLS 1.3 | PQ ready |

OpenBSD 8.0 ships LibreSSL 4.4. Check yours with `openssl version`. `heal` suggests `doas sysupgrade` to move to the latest release, and restarts services with `rcctl` (`doas rcctl reload nginx`). OpenBSD's own OpenSSH, in base, has offered `mlkem768x25519-sha256` by default since OpenSSH 10.0.

Sources: the LibreSSL [4.1.0](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.1.0-relnotes.txt), [4.2.0](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.2.0-relnotes.txt), [4.3.0](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.3.0-relnotes.txt) and [4.4.0](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.4.0-relnotes.txt) release notes, and the default group lists in OpenBSD's [lib/libssl/t1_lib.c](https://github.com/openbsd/src/blob/master/lib/libssl/t1_lib.c).

### No OpenBSD binary: build from source

Rust's OpenBSD targets are tier 3: the Rust project publishes no prebuilt standard library for them, so there's no supported way to cross-compile from Linux in CI. OpenBSD packages Rust, so build it there:

```bash
doas pkg_add rust
cargo install pq-doctor
```

That needs a C compiler (base clang is enough), because the TLS library, aws-lc-rs, builds from C. The result is in `~/.cargo/bin/pq-doctor`.
