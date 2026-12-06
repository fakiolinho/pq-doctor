# Docker

Containers carry their own OpenSSL, PHP, Node or Python, often older than the host's. A post-quantum host can run classical containers. pq-doctor checks them three ways.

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
| `--online` | Pull the image if it isn't local, and test outbound rows for real from inside the containers. Without it, nothing is pulled and the in-container scans are offline: the image must be present locally (`docker pull`), or use `--binary` |
| `--plan` | Print every `docker` command it would run and what it would contact, then exit |
| `--fix`, `--json`, `--strict`, `--brief` | As everywhere |

**The fix plan knows it's a container.** Instead of `do-release-upgrade`, it tells you to rebuild on a newer base image: `ubuntu:26.04`, the `trixie` variants of `php`, `node` and `python`, or an EL10 UBI. Upgrading packages inside a running container doesn't survive a redeploy.

!!! note "Containers that can't be audited"
    A row stays unknown when the container has a read-only root filesystem (pq-doctor can't copy itself in), or when it has nothing to check: no TLS library, runtimes or services. Use `probe` from another container for those.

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

Or check the finished image in CI without changing it:

```bash
docker run -d --name candidate my-app:"$GIT_SHA"
pq-doctor docker candidate --strict --fix
```

## The image

Two flavours, both on GHCR and Docker Hub (`fakiolinho/pq-doctor`), for linux/amd64 and linux/arm64:

| Flavour | Tags | Size | Use it for |
|---|---|---|---|
| **Default** (distroless) | `0.11.2`, `0.11`, `0`, `latest` | ~3 MB compressed | CI gates, Kubernetes, `COPY --from`, `docker run ... probe` |
| **Alpine** | `0.11.2-alpine`, `0.11-alpine`, `0-alpine`, `alpine` | ~10 MB compressed | A shell next to pq-doctor: `docker run -it --entrypoint sh fakiolinho/pq-doctor:alpine`, with `openssl`, `curl` and `jq` for cross-checking and scripts |

The alias and `-alpine` tags start with 0.6.0; 0.5.0 and earlier have only the full version and `latest`. Pin `0.11` to get fixes automatically, or the full version for reproducible builds.

Both flavours are scanned for vulnerabilities (Trivy) before every release, and a release with a fixable critical or high finding doesn't publish. The published images are rescanned every week; when a fix appears in a base package, a patch release ships it. The distroless flavour has almost nothing to patch; the Alpine one carries Alpine's packages, so prefer distroless unless you need the shell.

| | |
|---|---|
| Name | `ghcr.io/fakiolinho/pq-doctor:<tag>` or `fakiolinho/pq-doctor:<tag>` |
| Platforms | linux/amd64, linux/arm64 |
| Base | `gcr.io/distroless/static-debian12:nonroot` (default) or `alpine:3.25` (Alpine) |
| User | 65532 (non-root) |
| Entrypoint | `pq-doctor`; default command `k8s` |
| Signed | cosign keyless, with SBOM and provenance; see [Verify a download](../getting-started/verify.md) |
