# Verify a download

Every release can be checked three ways, and none of them needs a key from us. Signatures are **keyless**: GitHub Actions proves its identity to Sigstore, which records each signature in a public transparency log.

## Container image: cosign

```bash
cosign verify ghcr.io/fakiolinho/pq-doctor:latest \
  --certificate-identity-regexp '^https://github.com/fakiolinho/pq-doctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

This succeeds only for images signed by this repository's release workflow, from a version tag. The release workflow runs exactly this check on every image it publishes.

Use cosign 3 or newer (`brew install cosign`). Images up to 0.6.0 were signed with cosign 2: on GHCR, add `--new-bundle-format=false` to verify those.

To enforce it in Kubernetes, use a [Kyverno](https://kyverno.io/) or [Sigstore policy-controller](https://docs.sigstore.dev/policy-controller/overview/) policy with the same identity and issuer.

The image also carries an SPDX **SBOM** and SLSA **provenance**:

```bash
docker buildx imagetools inspect ghcr.io/fakiolinho/pq-doctor:latest --format '{{ json .SBOM }}'
```

## Binaries and packages: GitHub attestations

Every `.tar.gz`, `.deb`, `.rpm` and the SBOM file have build provenance:

```bash
gh attestation verify pq-doctor-x86_64-unknown-linux-musl.tar.gz --repo fakiolinho/pq-doctor
```

The release also attaches the same statement as `pq-doctor.intoto.jsonl`, for tools that read an in-toto envelope directly.

## Release files: cosign signatures

Every release file also has a keyless cosign **Sigstore bundle** (`.sigstore.json`), which contains the signature, its short-lived certificate and the transparency-log proof. For example:

```bash
cosign verify-blob \
  --bundle pq-doctor-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/fakiolinho/pq-doctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pq-doctor-x86_64-unknown-linux-musl.tar.gz
```

The identity and issuer are the release workflow and its tag, the same as the container image. Use the `.sigstore.json` next to the file you downloaded. Cosign 3 is the simplest (`brew install cosign`).

## Checksums

`SHA256SUMS` lists the archives, packages, installers and SBOM that you download. `install.sh` and the Homebrew formula check against it automatically. By hand:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

## SBOM

Each release includes `pq-doctor.cdx.json`, a CycloneDX 1.6 SBOM listing every Rust crate in the binary and its license.

## About these signatures

Sigstore, GitHub attestations and GPG all use classical signatures today (ECDSA, Ed25519, RSA). Post-quantum signatures for these systems are still being standardised. Like the certificates pq-doctor reports on, this is the authentication migration that comes after key exchange.
