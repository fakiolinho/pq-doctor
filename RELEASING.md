# Releasing pq-doctor

Releases are cut by pushing a version tag. Everything after that is automated by [.github/workflows/release.yml](.github/workflows/release.yml).

## Where releases go

| What | Where | Install |
|---|---|---|
| Static Linux binaries (x86_64, arm64, musl), macOS binaries (arm64, x86_64), `SHA256SUMS` and build provenance | [GitHub Releases](https://github.com/fakiolinho/pq-doctor/releases) | download, or `curl .../releases/latest/download/pq-doctor-<target>.tar.gz` |
| The crate | [crates.io](https://crates.io/crates/pq-doctor) | `cargo install pq-doctor` |
| Container image (linux/amd64, linux/arm64) | [GitHub Container Registry](https://github.com/fakiolinho/pq-doctor/pkgs/container/pq-doctor) | `docker pull ghcr.io/fakiolinho/pq-doctor:<version>` |
| Documentation | [GitHub Pages](https://fakiolinho.github.io/pq-doctor/) | |

## Versioning

- The version lives in `Cargo.toml` (`[package] version`). The release workflow refuses a tag that doesn't match it, or one without a matching `## <version>` section in `CHANGELOG.md`.
- Semantic versioning. Before 1.0, a minor bump (0.3 → 0.4) may change JSON fields or flags, and the changelog says so.
- Pre-releases use a hyphen (`0.4.0-rc.1`). They're published as GitHub pre-releases and never tagged `latest` in the container registry.

## Steps

1. **Make sure `main` is green**: the last CI run's "All checks passed" succeeded.
2. **Set the version** in `Cargo.toml`, then run `cargo build` so `Cargo.lock` follows.
3. **Update `CHANGELOG.md`**: rename "Unreleased" to `## 0.4.0 - YYYY-MM-DD` and add a fresh empty "Unreleased" section above it. The release notes are taken from this section.
4. **Commit and push to `main`:**

    ```bash
    git commit -am "Release 0.4.0"
    ```

5. **Tag and push the tag:**

    ```bash
    git tag -a v0.4.0 -m "pq-doctor 0.4.0"
    ```

    ```bash
    git push origin v0.4.0
    ```

6. **Watch the Release workflow.** It runs these jobs:
    1. checks the tag against `Cargo.toml` and `CHANGELOG.md`;
    2. runs all of CI;
    3. builds and smoke-tests the binaries (the Linux ones must be static);
    4. creates the GitHub Release with the binaries, `SHA256SUMS`, provenance and notes;
    5. pushes the container image;
    6. publishes to crates.io (when `CRATES_PUBLISH` is `true`);
    7. redeploys the docs site.

7. **Check that the release installs:**

    ```bash
    cargo install pq-doctor --version 0.4.0
    ```

## If something goes wrong

- **A job failed before the GitHub Release was created:** nothing was published. Fix the problem on `main`, delete the tag (`git push --delete origin v0.4.0` and `git tag -d v0.4.0`), then tag again.
- **Publishing to crates.io failed:** rerun the `crates-publish` job. It skips a version that's already published. Nothing on crates.io can be replaced: a broken version can only be yanked (`cargo yank --version 0.4.0`).
- **The release was published but is broken:** don't reuse the version number. Release a fixed `0.4.1`.

## One-time setup (repository owner)

- **Pages:** in Settings → Pages, the source is "GitHub Actions" (done).
- **Branch protection on `main`:** requires the "All checks passed" status, linear history and resolved conversations, and blocks force pushes and deletion (done).
- **Private vulnerability reporting:** enabled in Settings → Security, so that [SECURITY.md](SECURITY.md) works.
- **Container visibility:** after the first image push, make the `pq-doctor` package public in its package settings if it isn't already.
- **crates.io (trusted publishing).** Trusted publishing can only be configured on a crate that already exists, so the first version was published by hand (0.3.0). To switch the workflow on:
    1. On [crates.io](https://crates.io/crates/pq-doctor/settings), open the crate's Settings → Trusted Publishing, and add a GitHub publisher: owner `fakiolinho`, repository `pq-doctor`, workflow `release.yml`, no environment.
    2. Turn the job on:

        ```bash
        gh variable set CRATES_PUBLISH --body true --repo fakiolinho/pq-doctor
        ```

    From the next release on, the workflow publishes the crate with a short-lived OIDC token. No crates.io token is stored in the repository.
