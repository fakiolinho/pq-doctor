# Docker

Containers carry their own OpenSSL, PHP, Node or Python, often older than the host's. A post-quantum host can run classical containers. pq-doctor checks them from inside (`docker`), from the host without exec (`docker --no-exec`), from the network (`probe`), and before they run ([`image`](images.md)).

Podman (rootless too), containerd through nerdctl, and Incus work the same way with `--engine`: see [Other runtimes and orchestrators](orchestrators.md#podman-containerd-and-incus). Swarm services: [`pq-doctor swarm`](orchestrators.md#docker-swarm).

## Audit running containers from the host

```bash
pq-doctor docker                 # every running container
pq-doctor docker web worker db   # just these
pq-doctor docker --fix           # with the fix plan
```

```
pq-doctor · docker · 17 layers checked

  x app · System OpenSSL            not PQ ready
  x app · HTTPS on this box (:443)  not PQ ready
  x app · nginx config              not PQ ready
  + app · SSH client (outbound)     PQ ready
  x app · curl outbound             not PQ ready
  x app · PHP outbound (curl ext)   not PQ ready
  x app · PostgreSQL (:5432)        not PQ ready
  + api · System OpenSSL            PQ ready
  + api · HTTPS on this box (:443)  PQ ready
  + api · curl outbound             PQ ready
  x cache · Redis (:6379)           not PQ ready
  ? sidecar                         unknown

  7 PQ ready · 9 not PQ ready · 1 unknown
```

For each container, pq-doctor:

1. takes a **static Linux pq-doctor** for that container's CPU architecture from `ghcr.io/fakiolinho/pq-doctor:<version>` (or `--binary`). The image must already be local: pq-doctor pulls it only with `--online` (otherwise `docker pull` it first);
2. copies it to `/tmp/.pq-doctor` inside the container (`docker cp`);
3. runs the host audit **inside** (`docker exec`, as root, read-only), so it sees that container's own TLS library, runtimes, config and listening services;
4. reads the JSON back, then **removes the copy**. That works even in distroless images without `rm`.

Your images, Compose files and running processes aren't changed. It needs the `docker` CLI and access to the Docker daemon, which on Linux usually means root or the `docker` group.

| Option | Effect |
|---|---|
| `[CONTAINERS]...` | Names or IDs. Default: every running container. |
| `--image <ref>` | Where to take the static binary from (default: the matching pq-doctor release image) |
| `--binary <path>` | Use this static Linux binary instead (e.g. from a release `.tar.gz`) |
| `--no-exec` | Read each container's filesystem from the host instead of exec'ing into it ([below](#without-exec-docker-no-exec)) |
| `--online` | Pull the image if it isn't local, and test outbound rows for real from inside the containers. Without it, nothing is pulled and the in-container scans are offline: the image must be present locally (`docker pull`), or use `--binary` |
| `--plan` | Print every `docker` command it would run and what it would contact, then exit |
| `--fix`, `--json`, `--strict`, `--brief` | As everywhere |

**The fix plan knows it's a container.** Instead of `do-release-upgrade`, it tells you to rebuild on a newer base image: `ubuntu:26.04`, the `trixie` variants of `php`, `node` and `python`, or an EL10 UBI. Upgrading packages inside a running container doesn't survive a redeploy.

!!! note "Containers that can't be audited"
    A row stays unknown when the container has a read-only root filesystem (pq-doctor can't copy itself in), or when it has nothing to check: no TLS library, runtimes or services. Use `probe` from another container for those.

## Without exec: `docker --no-exec`

Where change control forbids `docker exec` (or copying anything into a container), read the containers from the host instead:

```bash
pq-doctor docker --no-exec             # every running container
pq-doctor docker --no-exec web worker  # just these
```

For each container, pq-doctor streams its filesystem with `docker export` and reads it in memory, the way [`pq-doctor image`](images.md) reads an image: the OS, the system OpenSSL, the runtimes and their TLS libraries, Go binaries. Nothing is copied in, nothing runs inside, nothing is written to disk, and no image is needed. `docker export` shows the container's filesystem as it is now, so a package installed after start counts.

The trade-off:

| | `docker` (exec) | `docker --no-exec` |
|---|---|---|
| Inside the container | Copies pq-doctor in and runs it as root | Nothing |
| TLS libraries and runtimes | Asked directly (`openssl version`, `node -p …`) | Read from the files: version strings and package databases |
| Listening services (HTTPS, PostgreSQL, Redis, …) | Handshakes on the container's own ports | **Not checked**: probe them with `pq-doctor probe` from the same network |
| Outbound rows | Inferred, or tested with `--online` | Always inferred from versions |
| Containers with a read-only root filesystem, distroless | Read-only roots can't be audited | Work |

Rows look the same (`app · System OpenSSL`), and the footer says they came from `--no-exec`. `--binary` and `--image` don't apply.

## Probe services on a Docker network

To check what your services *offer* other containers (a database, Redis, an internal API), run the image on the same network:

```bash
docker run --rm --network myapp_default ghcr.io/fakiolinho/pq-doctor probe postgres://db redis://cache:6379 https://api:8443
```

Or as a Compose service you run on demand:

```yaml
services:
  pq-doctor:
    image: ghcr.io/fakiolinho/pq-doctor:latest
    command: ["probe", "postgres://db", "redis://cache:6379", "--fix"]
    profiles: ["audit"]   # only runs with: docker compose run --rm pq-doctor
```

## Bake it into your images (CI gates)

The image's binary is static, so you can copy it into any base, Debian, Ubuntu, Alpine or distroless, and fail the build if the image is classical:

```dockerfile
FROM php:8.4-fpm-trixie
COPY --from=ghcr.io/fakiolinho/pq-doctor:latest /usr/local/bin/pq-doctor /usr/local/bin/pq-doctor
RUN pq-doctor scan --strict --brief
```

Or check the finished image in CI without changing or running it, with [`pq-doctor image`](images.md):

```bash
docker save my-app:"$GIT_SHA" | pq-doctor image - --strict --fix
```

To also check the services it listens on, run it and audit the container:

```bash
docker run -d --name candidate my-app:"$GIT_SHA"
pq-doctor docker candidate --strict --fix
```

## The image

Two flavours, both on GHCR and Docker Hub (`fakiolinho/pq-doctor`), for linux/amd64 and linux/arm64:

| Flavour | Tags | Size | Use it for |
|---|---|---|---|
| **Default** (distroless) | `0.33.0`, `0.17`, `0`, `latest` | ~3 MB compressed | CI gates, Kubernetes, `COPY --from`, `docker run ... probe` |
| **Alpine** | `0.33.0-alpine`, `0.17-alpine`, `0-alpine`, `alpine` | ~10 MB compressed | A shell next to pq-doctor: `docker run -it --entrypoint sh fakiolinho/pq-doctor:alpine`, with `openssl`, `curl` and `jq` for cross-checking and scripts |

The alias and `-alpine` tags start with 0.6.0; 0.5.0 and earlier have only the full version and `latest`. Pin `0.17` to get fixes automatically, or the full version for reproducible builds.

Both flavours are scanned for vulnerabilities (Trivy) before every release, and a release with a fixable critical or high finding doesn't publish. The published images are rescanned every week; when a fix appears in a base package, a patch release ships it. The distroless flavour has almost nothing to patch; the Alpine one carries Alpine's packages, so prefer distroless unless you need the shell.

| | |
|---|---|
| Name | `ghcr.io/fakiolinho/pq-doctor:<tag>` or `fakiolinho/pq-doctor:<tag>` |
| Platforms | linux/amd64, linux/arm64 |
| Base | `gcr.io/distroless/static-debian12:nonroot` (default) or `alpine:3.25` (Alpine) |
| User | 65532 (non-root) |
| Entrypoint | `pq-doctor`; default command `k8s` |
| Signed | cosign keyless, with SBOM and provenance; see [Verify a download](../getting-started/verify.md) |

## Docker Desktop extension

The preview Docker Desktop extension adds a **pq-doctor** tab to the sidebar with three actions:

- **This host**: runs `pq-doctor scan` against the machine Docker Desktop runs on, with `--online` opt-in.
- **Repository**: picks or types a repository, runs `pq-doctor code` (all supported stacks), shows the findings and fix plans, and can print the safe-fixes diff (`code --diff`).
- **Probe endpoint**: runs `pq-doctor probe` for a TLS, SSH, database, SMTP or other target you enter.

It ships the signed `pq-doctor` release binaries as host executables for macOS, Linux and Windows on amd64 and arm64. There is no backend container, no Docker socket access and no credentials; the host binary is read-only unless you run the CLI's own `--write` elsewhere. Reports are rendered from the CLI's JSON output unchanged.

```bash
docker extension install fakiolinho/pq-doctor-extension:0.33.0
```

Open Docker Desktop → **Extensions → pq-doctor**. Docker Desktop blocks unlisted extensions when **Settings → Extensions → Allow only extensions distributed through the Docker Marketplace** is enabled; turn that off to install the preview locally, or use the [share link](https://open.docker.com/extensions/marketplace?extensionId=fakiolinho/pq-doctor-extension&tag=0.33.0). Public Marketplace submissions are currently paused. The extension source and build instructions are in [`docker-extension/`](https://github.com/fakiolinho/pq-doctor/tree/main/docker-extension).
