# pq-doctor

**Is your stack post-quantum?** pq-doctor checks whether each layer of your infrastructure negotiates hybrid **ML-KEM** key exchange (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH). That's the protection against "harvest now, decrypt later". It also prints a fix plan for every layer that is still classical.

This image is a ~6 MB static binary on distroless, non-root, for linux/amd64 and linux/arm64.

**Tags:** `latest`, `0`, `0.6`, `0.6.0` (distroless). Add `-alpine` (or use `alpine`) for a flavour with a shell, `openssl`, `curl` and `jq`. It's signed with cosign (keyless), carries an SBOM and SLSA provenance, and is scanned for vulnerabilities before every release and weekly after. It's the same image as `ghcr.io/fakiolinho/pq-doctor`.

## Use it

Probe anything you can reach:

```bash
docker run --rm IMAGE probe example.com ssh://git.example.com postgres://db.internal --fix
```

Probe services on your Compose network:

```bash
docker run --rm --network myapp_default IMAGE probe postgres://db redis://cache:6379
```

Add pq-doctor to your own images as a CI gate. The binary is static, so it works in any base, Alpine included:

```dockerfile
COPY --from=IMAGE /usr/local/bin/pq-doctor /usr/local/bin/pq-doctor
RUN pq-doctor --offline --strict --brief
```

Audit a whole Kubernetes cluster:

```bash
kubectl apply -f https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor.yaml
```

To audit a **server** or **all running containers** from the host, install the binary instead (`brew install fakiolinho/tap/pq-doctor`, or `curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh`), then run `sudo pq-doctor` or `pq-doctor docker`.

## Verify

```bash
cosign verify IMAGE \
  --certificate-identity-regexp '^https://github.com/fakiolinho/pq-doctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Links

- Documentation: https://fakiolinho.github.io/pq-doctor/
- Source, issues and releases: https://github.com/fakiolinho/pq-doctor
- License: MIT
