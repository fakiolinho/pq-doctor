# GitHub Action

The composite action installs a pinned pq-doctor and runs one command, so a
workflow doesn't need its own install step. It works on Linux, macOS and
Windows runners. It is listed on the [GitHub Marketplace](https://github.com/marketplace/actions/pq-doctor); the `uses:` line is the same either way.
The job log carries the same pq-doctor wordmark and concrete upgrade targets
(`Node 24.x / 22.20+ LTS`, `Go 1.24+`, `JDK 25.0.5+ or 27+`, ...) as a local terminal run;
the same applies to the binary installed in GitLab CI or Bitbucket Pipelines.

The recommended command for a repository workflow is **`audit`**: it checks the
source and probes the live endpoints you declare, then produces one report, one
verdict and one fix plan. Source-only `info` rows do not fail `--strict` when
the live targets have real verdicts; `--strict` exits 2 when a judged row is
not PQ ready or coverage is below `--min-coverage`, and exits 3 when nothing was
judged or a declared target could not be tested. `--strict-partial` also fails
partly ready rows with exit 2. Use `--allow-unreachable` to let an unreachable
target pass again (zero judged rows still exits 3).

The action also writes a tight result to the run's **job summary**: the verdict
(or an explicit "Nothing judged" for source-only scans), the rows that need
attention, and their next step. With `annotations: true` (the default), `code`
findings appear inline on the changed files as errors/warnings (and info rows
as a single notice at their first call site); other rows become job-level
errors/warnings. A full repo of findings is capped, not flooded. Set
`summary: "false"` or `annotations: "false"` to turn either off, or use
`${{ steps.pq.outputs.exit-code }}` (give the step an `id: pq`) to branch on
the exact exit status.

```yaml
      - uses: actions/checkout@v4
      - id: pq
        uses: fakiolinho/pq-doctor@v0.65.4
        with:
          command: audit
          args: >-
            . --no-host --strict --fix
            --target https://shop.example.com
            --target https://api.example.com
```

| Command | Use it for |
|---|---|
| `audit` | Source + live endpoints in one gate (recommended in CI) |
| `scan` | The machine or self-hosted runner itself |
| `code` | Source only, or SARIF upload to GitHub code scanning |
| `probe` | A list of endpoints without a repository |
| `k8s`, `docker`, `cloud`, `image` | Cluster, container, cloud or image audits |

The separate **pq-bot** action (`fakiolinho/pq-doctor/pq-bot`) comments on pull
requests with Post-Quantum Index verdicts and upgrade PRs; it is not the root
Marketplace action documented here. The reusable `pq-badge.yml` workflow is the
other callable workflow documented below.

```yaml
name: Post-quantum
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  pq:
    runs-on: ubuntu-latest
    steps:
      - uses: fakiolinho/pq-doctor@v0.65.4
        with:
          command: probe
          args: --format sarif -o pq.sarif --strict https://shop.example.com https://api.example.com

      - name: Upload to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pq.sarif
          category: pq-doctor-probe
```

The action step exits **2** when a gate fails (`--strict`, or coverage below
`--min-coverage`), so upload the SARIF with `if: always()` and let the gate mark
the job red.


A third-party endpoint you do not control can fail your pipeline when its TLS
changes. Put those probes in a separate step with `continue-on-error: true`,
and keep the blocking `audit` to your own source and endpoints. Schedule the
third-party probe if you want to notice changes without blocking PRs:

```yaml
      - name: Third-party feed (non-blocking)
        continue-on-error: true
        uses: fakiolinho/pq-doctor@v0.65.4
        with:
          command: probe
          args: --strict https://status.example.net
```

## Inputs

| Input | Default | What it does |
|---|---|---|
| `command` | `scan` | The pq-doctor command: `audit`, `scan`, `code`, `probe`, `k8s`, `pcap`, `docker`, `cloud`, `merge`, ... |
| `args` | `--strict --fix` for `scan`, empty otherwise | Arguments for that command, as one shell string |
| `version` | action tag | Version to install, for example `0.65.4`. Defaults to the version in the action ref, or the latest release when the ref isn't a version tag |
| `install-dir` | runner temp | Where to install the binary |
| `install-only` | `false` | Install pq-doctor and skip running a command, for a later shell step |
| `summary` | `true` | Append the compact Markdown result to the GitHub Actions job summary |
| `annotations` | `true` | Emit GitHub annotations: inline for `code`, job-level for other rows |

## Outputs

| Output | What it is |
|---|---|
| `exit-code` | The pq-doctor exit status: `0` ok, `2` gate failed, `3` nothing to judge or a declared target could not be tested, `1` error |

## Scan this machine on a schedule

```yaml
      - uses: fakiolinho/pq-doctor@v0.65.4
        with:
          command: scan
          args: --min-coverage 80 --fix
          version: 0.65.4
```

Start with `--min-coverage` and raise it as rows turn green; switch to
`--strict` when nothing is left. Both exit **2** on failure and **3** when there
was nothing to judge or a declared target could not be tested (unless
`--allow-unreachable`; zero judged rows still exits 3).

## Audit source code (all supported stacks)

`pq-doctor code` emits SARIF locations pointing at the real source and config lines, so alerts show inline in GitHub code scanning:

```yaml
      - uses: actions/checkout@v4
      - uses: fakiolinho/pq-doctor@v0.65.4
        with:
          command: code
          args: . --strict --format sarif -o pq-code.sarif

      - name: Upload to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pq-code.sarif
          category: pq-doctor-code
```

For a non-blocking first run, omit `--strict`, or use `--min-coverage 0`. `--diff` prints the safe fixes as a unified diff, and `--write` applies them in the workspace (useful before a commit or PR).

## Probe a list of endpoints

```yaml
      - uses: fakiolinho/pq-doctor@v0.65.4
        with:
          command: probe
          args: --file endpoints.txt --cbom -o cbom.json
```

`--cbom` prints a CycloneDX 1.6 CBOM instead of a table. Use `-o` to keep it
out of the log, then upload it as an artifact or feed your crypto register.

## Images and standard input

The action runs one command with arguments; it can't pipe `docker save` into
`pq-doctor image`. Install first, then use a shell step:

```yaml
      - uses: fakiolinho/pq-doctor@v0.65.4
        with:
          install-only: "true"
      - run: docker save my-app:${{ github.sha }} | pq-doctor image - --strict
```

## Add the post-quantum badge

The action runs the gate; the [reusable badge workflow](ci.md#a-post-quantum-badge) publishes a `passing · 94%` shields.io badge to a `badges` branch. Call it beside the action (or on its own):

```yaml
jobs:
  pq:
    permissions:
      contents: write
    uses: fakiolinho/pq-doctor/.github/workflows/pq-badge.yml@v0.65.4
    with:
      targets: https://shop.example.com https://api.example.com
```

```md
[![post-quantum](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/badges/pq.json)](https://github.com/OWNER/REPO/actions/workflows/post-quantum.yml)
```

## Pinning

`uses: fakiolinho/pq-doctor@v0.65.4` pins the action to the release tag. For a
fully immutable pin, use the tag's commit SHA. `version` pins the binary; it
defaults to the version in the action ref (`v0.65.4` installs `0.65.4`), so the
action ref and the binary stay in lockstep. Set `version` explicitly when the
action ref isn't a version tag (a branch or a commit SHA).

The action runs `install.sh` or `install.ps1` from its own checkout, not from
the docs site, so the installer is pinned by the action ref too. It checks the
downloaded binary against the release's `SHA256SUMS` before installing it.
