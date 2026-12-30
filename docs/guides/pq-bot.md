# PQ Doctor Bot

The **pq-doctor bot** is a separate GitHub Action (`fakiolinho/pq-doctor/pq-bot`, not the root Marketplace action) that comments on pull requests with measured post-quantum verdicts and, when explicitly enabled, opens evidence-backed upgrade PRs.

It reads the same [Post-Quantum Index](https://postquantumindex.org/) data as the rest of the project. It does not use version numbers alone, does not auto-merge, and does not rewrite image digests.

## Comment mode

Comment mode only needs `contents: read` and `pull-requests: write`; it never needs `contents: write`. Add a workflow that runs on pull requests:

```yaml
name: PQ Doctor Bot

on:
  pull_request:
    paths:
      - "**/Dockerfile*"
      - "**/compose*.yml"
      - "**/compose*.yaml"
      - "**/package.json"
      - "**/package-lock.json"
      - "**/requirements*.txt"
      - "**/pyproject.toml"
      - "**/go.mod"
      - "**/Cargo.lock"
      - "**/composer.json"
      - "**/composer.lock"
      - "**/Gemfile"

permissions:
  contents: read
  pull-requests: write

jobs:
  pq-bot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: fakiolinho/pq-doctor/pq-bot@v0.65.3
        with:
          mode: comment
```

Pin the action to a release tag that contains `pq-bot/` (`v0.65.3` or newer). Copyable workflow files are in `examples/workflows/pq-bot-comment.yml` and `examples/workflows/pq-bot-upgrade.yml`.

The workflow posts one sticky comment per pull request with:

- file and line
- artifact and version
- before and after verdicts
- the nearest measured PQ-ready **upgrade** version when the artifact is not ready (or `no measured ready target`)
- key exchange
- index evidence and signed receipt links

The same comment renderer is used by the GitHub Action, the GitLab component and the Bitbucket Pipe, so all three show the same upgrade guidance.

A second run updates the same comment instead of adding another. Fork pull requests get a read-only token; the check still runs, and the bot skips writing the comment if GitHub refuses it.

## Upgrade mode

Upgrade mode runs on a schedule or manually from the default branch and opens one PR per product when the current line is measured **Not PQ ready** and a newer line is measured **PQ ready by default**. It needs `contents: write` because it pushes `pq-bot/<product>` branches, `pull-requests: write` to open or update PRs, and `issues: write` to open or update the no-same-line-ready issues.

```yaml
name: PQ Doctor Bot upgrades

on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions:
  contents: write
  issues: write
  pull-requests: write

jobs:
  pq-bot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: fakiolinho/pq-doctor/pq-bot@v0.65.3
        with:
          mode: upgrade
```

The bot updates Dockerfile and Compose image tags plus supported manifest constraints (`package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `composer.json`, `composer.lock` and `Gemfile` where the version constraint is safe to change). It skips digest-pinned lines, unmeasured versions, “PQ ready after configuration” lines, products with no measured ready line, end-of-life targets from `eol.json`, and exact lockfile versions that need a registry patch lookup.

It chooses the lowest ready supported target above the current version, skips targets marked end-of-life in `eol.json`, and uses an LTS target when it is the nearest supported line. Each product declares its `line_depth` in the index (1 for major-only lines such as nginx 1.x, 2 for major.minor lines such as Python 3.8.x, Go 1.23.x, Alpine 3.21.x, Ruby 3.1.x, Erlang 27.x and PHP 8.4.x). If the only measured ready release is in a different line, it opens an issue titled `No PQ ready release in the 3.8.x line` (or `N.x` for depth 1) with the evidence links instead of a PR. Databases and brokers never receive automatic major upgrade PRs.

Each PR includes the before and after index evidence, the change type (patch/minor/major), the deciding component from the index, the upstream release-notes warning, and the verification command. A rerun updates the same open PR for that product. It is never auto-merged.

For upgrade mode to open pull requests with the workflow `GITHUB_TOKEN`, enable **Settings → Actions → General → Workflow permissions → Allow GitHub Actions to create and approve pull requests** in the caller repository. Without that setting the bot can push the branch and open issues, but `gh pr create` is refused by GitHub. Alternatively pass a GitHub App token.

## GitLab and Bitbucket (experimental)

The GitLab and Bitbucket providers are experimental. They share the same index and upgrade logic and have tests, but they have not had a real-world run in those systems yet.

For GitLab, use `pq-bot/gitlab/templates/pq-bot.yml` as a component, or run the container image `ghcr.io/fakiolinho/pq-bot:0.65.4` with `--provider gitlab`. Set a masked `GITLAB_TOKEN` with `api` and `write_repository` scope. Comment mode runs in a merge request pipeline; upgrade mode runs from a scheduled pipeline and opens merge requests or issues.

For Bitbucket, use the Docker image with `--provider bitbucket` (or the Pipe metadata in `pq-bot/bitbucket/pipe.yml`). Set a secured repository variable `BITBUCKET_TOKEN` with pull-request write and repository write permissions. Comment mode runs in a pull-request pipeline; upgrade mode runs from a scheduled or custom pipeline. Bitbucket Cloud repository issues must be enabled for major-line issue creation.

The container entrypoint accepts `MODE`, `CONFIG`, `INDEX_SOURCE`, `EOL_SOURCE`, `DRY_RUN` and `PQ_BOT_PROVIDER` environment variables.

## Configuration

Create `.github/pq.yml`:

```yaml
version: 1

comment:
  enabled: true
  fail-on: never        # never | not-ready | regression
  update-sticky: true

upgrade:
  enabled: false
  labels: [pq-upgrade]
  one-pr-per: product
  ignore: []
  max-prs: 3
  paths:
    - Dockerfile
    - compose.yaml
    - requirements.txt
    - go.mod
    - Cargo.lock
```

- `comment.fail-on: never` reports only. `not-ready` fails when a changed artifact is measured Not PQ ready. `regression` fails when a change moves an artifact to a worse measured state.
- `upgrade.enabled` defaults to `false`; set it to `true` for upgrade mode to open PRs or issues.
- `upgrade.paths` limits which files upgrade mode reads. When empty, tracked supported files are scanned.
- `upgrade.ignore` lists product ids to skip.
- `upgrade.max-prs` caps upgrade PRs per run; default 3.

## Run locally

The script uses only Python 3 and has a dry-run mode:

```bash
python3 pq-bot/pq_bot.py \
  --mode comment \
  --repo-dir . \
  --config examples/pq-bot.yml \
  --index-source https://postquantumindex.org/data/v1/index.json \
  --base-ref origin/main \
  --head-ref HEAD \
  --dry-run
```

For upgrade planning:

```bash
python3 pq-bot/pq_bot.py \
  --mode upgrade \
  --repo-dir . \
  --config .github/pq.yml \
  --index-source https://postquantumindex.org/data/v1/index.json \
  --dry-run
```

## Safety and limits

- When `index-source` is the default public URL, the bot verifies the signed snapshot with `scripts/verify_index_snapshot.py` before acting and refuses to run if verification fails. The verifier needs OpenSSL 3.5 or newer.
- Comment mode is read-only apart from one PR comment.
- Upgrade mode opens pull requests; it never pushes to the default branch and never merges.
- Only measured verdicts are used. Unmeasured versions are reported as “Not in index”.
- Third-party image rebuilds such as `bitnami/nginx` are not matched to official measured images.
- Digest-pinned images are skipped by upgrade mode until digest resolution is implemented.
- Image tags must match a measured variant exactly (with `slim` mapped to `debian-slim` and `jdk` to `temurin-jdk`). Untagged images match a `debian` or `default` variant, or the only measured variant; ambiguous tags are skipped.
- Exact lockfile versions that require a registry patch lookup (for example `Cargo.lock`) are reported in comments but skipped for automatic PRs.
