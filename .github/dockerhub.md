# pq-doctor

**Is your stack post-quantum?** pq-doctor checks whether each layer of your infrastructure negotiates hybrid **ML-KEM** key exchange (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH). That's the protection against "harvest now, decrypt later". It also prints a fix plan for every layer that is still classical.

## Tags

| Flavour | Tags | Size | For |
|---|---|---|---|
| **Default** (distroless, non-root) | `VERSION`, `MINOR`, `MAJOR`, `latest` | ~3 MB | CI gates, Kubernetes, `COPY --from`, `docker run ... probe` |
| **Alpine** (non-root) | `VERSION-alpine`, `MINOR-alpine`, `MAJOR-alpine`, `alpine` | ~10 MB | A shell next to pq-doctor, with `openssl`, `curl` and `jq` |

Both are static binaries for linux/amd64 and linux/arm64, signed with cosign (keyless), with an SBOM and SLSA provenance. Every release is scanned for vulnerabilities before it's published, and the published images are rescanned weekly. Pin `MINOR` to get fixes automatically, or `VERSION` for reproducible builds. It's the same image as `ghcr.io/fakiolinho/pq-doctor`.

## Use it

Probe anything you can reach:

```bash
docker run --rm IMAGE probe example.com ssh://git.example.com postgres://db.internal mysql://db2.internal --fix
```

Probe services on your Compose network:

```bash
docker run --rm --network myapp_default IMAGE probe postgres://db redis://cache:6379
```

A shell with pq-doctor, `openssl`, `curl` and `jq` for cross-checking:

```bash
docker run --rm -it --entrypoint sh IMAGE:alpine
```

Add pq-doctor to your own images as a CI gate. The binary is static, so it works in any base, Alpine included:

```dockerfile
COPY --from=IMAGE:MINOR /usr/local/bin/pq-doctor /usr/local/bin/pq-doctor
RUN pq-doctor scan --offline --strict --brief
```

Audit a whole Kubernetes cluster:

```bash
kubectl apply -f https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor.yaml
```

To audit a **server** or **all running containers** from the host, install the binary instead, then run `sudo pq-doctor scan` or `pq-doctor docker`:

```bash
brew install fakiolinho/tap/pq-doctor                               # macOS, Linux
curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh   # Linux, macOS
winget install fakiolinho.pq-doctor                                 # Windows
scoop bucket add fakiolinho https://github.com/fakiolinho/scoop-bucket; scoop install fakiolinho/pq-doctor   # Windows
```

## Verify

```bash
cosign verify IMAGE:VERSION \
  --certificate-identity-regexp '^https://github.com/fakiolinho/pq-doctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Use cosign 3 or newer.

## Links

- Documentation: https://fakiolinho.github.io/pq-doctor/
- What each row means: https://fakiolinho.github.io/pq-doctor/reference/findings/
- Source, issues and releases: https://github.com/fakiolinho/pq-doctor
- License: MIT
