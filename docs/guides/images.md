# Container images

`pq-doctor image` audits a container image **without running it**. It reads the image's layers, applies them the way a container runtime would, and judges what's inside: the OS, the system OpenSSL, the TLS stack of each runtime (Node.js, Python, Ruby, PHP, curl, Java) and every Go binary, with the same version thresholds as the host audit. Nothing in the image is executed, nothing is extracted to disk, and nothing is pulled unless you add `--online`.

Use it where `pq-doctor docker` (which execs into running containers) isn't allowed, before an image is deployed, or as a CI gate on the image you just built.

```bash
pq-doctor image node:22-slim               # an image the local Docker daemon has
pq-doctor image app.tar                    # a `docker save` archive (.tar or .tar.gz)
pq-doctor image ./oci-layout/              # an OCI image layout directory
docker save myimg | pq-doctor image -      # an archive on stdin
```

```
pq-doctor · image · 4 rows checked

  This machine
  x System OpenSSL          not PQ ready*  OpenSSL 3.0.17 has no ML-KEM; needs OpenSSL 3.5+; /usr/lib/aarch64-linux-gnu/libcrypto.so.3 (inferred)
  + Node.js outbound        PQ ready*      Node.js 22.21.1 at /usr/local/bin/node: OpenSSL 3.5.4 offers X25519MLKEM768 by default (inferred)
  i Image OS                info           Debian GNU/Linux 12 (from /etc/os-release)
```

*(Illustrative: run it on your own image for the real rows.)*

## What it reads

| Input | How |
|---|---|
| `docker save` archive | `manifest.json` gives the layer order; layers are plain tar, gzip or zstd. A whole archive compressed with gzip (`docker save img \| gzip`) works too. |
| OCI image layout (tar or directory) | `index.json` → the image manifest (through nested indexes, e.g. multi-platform) → its layers. A directory is only read where the manifest points, never outside it. |
| `-` | The same archive formats, from stdin. |
| A reference (`nginx:1.27`) | `docker image save <ref>` from the **local** Docker daemon, read as a stream. If the daemon doesn't have the image, pq-doctor stops and says so; `--online` lets the daemon pull it, through the [network gate](../reference/security.md#the-network-gate-and-air-gapped-mode). Air-gapped, a daemon on another machine (`DOCKER_HOST=tcp://…`, `ssh://…`) is refused. |

Inside the layers, pq-doctor keeps a few small files and scans a few kinds of file for version strings, and skips everything else:

| What | Where it looks |
|---|---|
| OS | `/etc/os-release` (or `/usr/lib/os-release`) |
| System OpenSSL | `libcrypto.so*` / `libssl.so*` in the library directories: the `OPENSSL_VERSION_TEXT` string inside the library itself (`OpenSSL 3.0.17 1 Jul 2025`). Without one, the package database: dpkg (`/var/lib/dpkg/status`, and `status.d/` in distroless images) or apk (`/lib/apk/db/installed`). RPM databases are not read; RPM-based images still have their `libcrypto` to read. |
| Node.js | The `node` binary: its version (from its release URL) and the OpenSSL it carries. A distro build without its own OpenSSL is judged by the system one. |
| Python, Ruby, PHP, curl | The executable (`python3.12`, `ruby`, `php`, `curl`), its version from the file name, `libruby`, or `php_version.h`; they use the system OpenSSL, so that decides. |
| Java | The JDK's `release` file and `conf/security/java.security` (or JDK 8's `lib/security`): JDK 25 from 25.0.5 and JDK 27+ offer ML-KEM by default (JDK 26 is not ready in the index; JEP 527), unless `jdk.tls.namedGroups`, disabled algorithms/protocol pins or a third-party provider change it. Includes are followed; an unreadable one makes the runtime unknown. |
| Go binaries | Any executable with Go build info: Go 1.24 and later offer `X25519MLKEM768` by default. |
| Other binaries with OpenSSL linked in | Any executable that carries an `OPENSSL_VERSION_TEXT`. |

Every row with a verdict is **inferred** from a version (the table marks it `*`, the detail says "(inferred)"): nothing in the image ran, so nothing negotiated anything. A runtime can be configured to offer different groups than its library's default; `pq-doctor docker` or `probe` against a running container measures that.

The fix plan knows it's an image: rebuild on a newer base (`debian:trixie`, `ubuntu:26.04`, an EL10 UBI, or the `trixie` variants of `node`, `python` and `php`) rather than upgrading packages inside it.

## Limits against archive bombs

The archive is read once, as a stream, in memory. Layer contents are never written to disk. These limits stop a hostile or broken archive; reaching one stops the command with exit 1 and says which:

| Limit | Value |
|---|---|
| Decompressed layer data, all layers together | 32 GiB |
| The archive itself | 64 GiB |
| Tar entries, all layers together | 4,000,000 |
| A path or link name (GNU long names, PAX) | 64 KiB |
| A file kept in memory (os-release, package databases, `release`) | 64 MiB each, 256 MiB together |
| A file scanned for version strings | 1 GiB (bigger files are skipped and counted under the table) |

Entry paths are normalised: a leading `/` or `./` is dropped, and an entry with `..` anywhere in its path is skipped (and counted). Symlinks are followed only inside the image's own file list, never on this machine, and `..` in a link can't climb above the image's root. Layer references in `manifest.json` or `index.json` that aren't plain relative paths or `sha256:<hex>` digests are errors.

## In CI

Gate the image you just built, before pushing it. No registry access and no Docker daemon privileges beyond `docker save`:

```bash
docker build -t myimg .
docker save myimg | pq-doctor image - --strict
```

`--strict` exits 2 if any row is not PQ ready; `--min-coverage <PERCENT>` gates on the share instead. With `--format sarif` the rows go to GitHub code scanning (see [CI and monitoring](ci.md)).

```yaml
# GitHub Actions
- run: docker build -t myimg .
- run: docker save myimg | pq-doctor image - --strict --format sarif -o pq-image.sarif
```

## Running containers, without exec

`pq-doctor docker --no-exec` reads each running container's filesystem from the host with `docker export`, streamed through the same reader (one flat layer), and gives the same rows. Nothing is copied into the container and nothing runs inside it. See [Docker](docker.md#without-exec-docker-no-exec) for the trade-off.

## Options

| Option | Effect |
|---|---|
| `<REF\|FILE\|->` | The image (one) |
| `--online` | Let the local daemon pull a reference it doesn't have |
| `--fix`, `--brief`, `--cbom`, `--json`, `--format`, `--strict`, `--min-coverage`, `--redact` | As everywhere |
| `--plan` | What it would read and run (`docker image inspect`, `docker image save`), and that it writes nothing |

The report's `scope` is `image`, and its `asset` is the reference you gave, else the archive's tag (`RepoTags`, or the OCI `io.containerd.image.name` annotation), else the image's config digest. `--asset` overrides it.
