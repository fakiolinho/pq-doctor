# CI and monitoring

Fixes slip back: a new server from an old image, a config copied from a 2019 blog post, a provider that rolls back. `--strict` makes pq-doctor exit with status **2** when any judged row is not PQ ready, and **3** when nothing was judged or a declared target could not be tested, so it can gate a pipeline or wake someone up.

Not there yet? Gate on progress instead: `--min-coverage <PERCENT>` exits **2** when fewer than that share of the judged rows are PQ ready, and **3** when nothing was judged or a declared target could not be tested, so coverage can't slide back while you work through the rest:

```bash
pq-doctor scan --min-coverage 80
```

Coverage is the verdict line's "17 of 31 judged rows PQ ready (54%)": judged rows are `pq`, `partial` and `not_pq`; partly ready counts as not yet PQ ready, unknown and info rows are left out and reported separately, and the percentage is rounded down. It is a count, not a score ([why](../concepts/how-it-works.md#why-coverage-and-not-a-score)). Raise the threshold as you fix rows, and switch to `--strict` when you reach zero red rows; the two work together too.

| Exit status | Meaning |
|---|---|
| 0 | Done; with `--strict`, nothing is not PQ ready; with `--strict-partial`, nothing is partly or not PQ ready; with `--min-coverage`, coverage is at or above the threshold |
| 1 | pq-doctor itself failed (bad arguments, an option the command doesn't take, unreadable file, no Kubernetes credentials) |
| 2 | `--strict` and at least one row is not PQ ready, `--strict-partial` and at least one row is partly ready (or not PQ ready), or coverage below `--min-coverage` |
| 3 | A gate was requested and nothing was judged (no row has a PQ verdict), or a declared target could not be tested (DNS failure, timeout, connection refused, a non-TLS reply, a closed/reset connection or TLS alert); `--allow-unreachable` waives only the declared-target failure |

`--strict` exits **2** when a judged row is not PQ ready, **3** when nothing was judged or a declared target could not be tested, and ignores `info` rows. Unknown and info rows are outside the coverage denominator. Unknown rows from declared targets fail the gate with exit 3; unknown rows the scan discovered on its own do not. Partly ready rows pass unless `--strict-partial` is set (which implies `--strict` and also fails them with exit 2). `--allow-unreachable` only stops an unreachable declared target from failing the gate: if zero rows were judged, exit 3 stays. When a gate passes with partly ready rows it prints `Gate passed with N partly ready rows: ...`; when it passes with allowed unreachable targets it prints `Gate passed with N unreachable target(s) allowed: ...`. `--fix` prints the step-by-step plan and changes nothing. A typo in a flag exits 1, never 2; treat anything but 0 as a failed gate.

### Gate truth table

Each row shows the exit code for a report that also has a PQ ready row (so at least one row is judged). Cells are exit codes:

| Row state | no gate | `--strict` | `--strict-partial` | `--min-coverage 100` |
|---|---|---|---|---|
| ready | 0 | 0 | 0 | 0 |
| partly ready | 0 | 0 | 2 | 2 |
| not PQ ready | 0 | 2 | 2 | 2 |
| unknown (declared target) | 0 | 3 | 3 | 3 |
| unknown (discovered by the scan) | 0 | 0 | 0 | 0 |
| info | 0 | 0 | 0 | 0 |

Unreachable declared targets are split by why they could not be tested:

| Unreachable reason | `--strict` (or `--min-coverage`) | with `--allow-unreachable` |
|---|---|---|
| `dns` | 3 | 0 if another row is judged; 3 (`Nothing to judge`) if nothing else is judged |
| `refused` | 3 | 0 if another row is judged; 3 (`Nothing to judge`) if nothing else is judged |
| `timeout` | 3 | 0 if another row is judged; 3 (`Nothing to judge`) if nothing else is judged |
| `closed` | 3 | 3 (`answered but gave no verdict`) |
| `reset` | 3 | 3 (`answered but gave no verdict`) |
| `not_tls` | 3 | 3 (`answered but gave no verdict`) |
| `tls_alert` | 3 | 3 (`answered but gave no verdict`) |
| `other` | 3 | 3 (`answered but gave no verdict`) |

Exit 2 wins over exit 3. `--allow-unreachable` only waives `dns`, `refused` and `timeout`; hosts that answered without a TLS verdict keep exit 3 with `Could not test (exit 3): <host> answered but gave no verdict (<reason>). --allow-unreachable does not cover hosts that answered.` With no judged row (info-only, discovered-unknown-only, or only waived unreachable targets) every gate column exits 3. `--strict-partial` implies `--strict`; combining flags fails with 2 if either fails, otherwise 3 if a declared target is unreachable or nothing was judged. Exit 2 closes with a line before `Contacted:` naming the rows (`Not PQ ready (exit 2): ...`) or, for coverage, `Coverage N% is below --min-coverage M (exit 2): ...`; JSON carries the same rows in `gate.failed_rows`.

A host you do not control can fail the pipeline when its TLS changes. Keep third-party probes in a separate job with `allow_failure: true` (GitLab) or `continue-on-error: true` (GitHub), and gate only your own source and endpoints. Schedule that job if you want to monitor third-party changes without blocking every merge request.

## GitHub Actions

The [composite action](github-action.md) installs a pinned version and runs one
command, so the workflow doesn't need its own install step. It also writes a
compact job summary and inline code annotations, so a reviewer sees the verdict
or concrete next step without opening the raw log:

```yaml
      - uses: actions/checkout@v4
      - uses: fakiolinho/pq-doctor@v0.65.3
        with:
          command: audit
          args: >-
            . --no-host --strict --fix
            --target https://shop.example.com
            --target https://api.example.com
```

Or probe a list of endpoints without a repository:

```yaml
      - uses: fakiolinho/pq-doctor@v0.65.3
        with:
          command: probe
          args: --strict https://shop.example.com https://api.example.com
```

Or install it yourself:

```yaml
name: Post-quantum
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:
jobs:
  pq:
    runs-on: ubuntu-latest
    steps:
      - name: Install pq-doctor
        run: curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
      - name: Probe production
        run: pq-doctor probe --strict --fix https://shop.example.com https://api.example.com
```

`install.sh` checks the download against the release's `SHA256SUMS` before installing it. Pin a version with `PQ_DOCTOR_VERSION=0.65.4` (put it before `sh`) so a new release can't change a build by itself.

### GitLab CI and Bitbucket Pipelines

The same binary runs in GitLab CI and Bitbucket Pipelines, with the same
wordmark and actionable upgrade targets in the job log. Download the checked
release binary in a step that has a shell (the distroless `pq-doctor` image has
no shell for a pipeline script):

```yaml
# GitLab CI
pq-doctor-code:
  image: debian:bookworm-slim
  variables:
    PQ_DOCTOR_VERSION: "0.65.4"
  before_script:
    - apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar
  script:
    - asset="pq-doctor-x86_64-unknown-linux-musl.tar.gz"
    - base="https://github.com/fakiolinho/pq-doctor/releases/download/v${PQ_DOCTOR_VERSION}"
    - curl -fsSL -o "/tmp/${asset}" "${base}/${asset}"
    - curl -fsSL -o /tmp/SHA256SUMS "${base}/SHA256SUMS"
    - (cd /tmp && grep " ${asset}$" SHA256SUMS | sha256sum -c -)
    - tar -xzf "/tmp/${asset}" -C /tmp pq-doctor
    - /tmp/pq-doctor code . --fix
```

```yaml
# bitbucket-pipelines.yml
pipelines:
  default:
    - step:
        image: debian:bookworm-slim
        script:
          - apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar
          - export PQ_DOCTOR_VERSION=0.65.4
          - asset="pq-doctor-x86_64-unknown-linux-musl.tar.gz"
          - base="https://github.com/fakiolinho/pq-doctor/releases/download/v${PQ_DOCTOR_VERSION}"
          - curl -fsSL -o "/tmp/${asset}" "${base}/${asset}"
          - curl -fsSL -o /tmp/SHA256SUMS "${base}/SHA256SUMS"
          - (cd /tmp && grep " ${asset}$" SHA256SUMS | sha256sum -c -)
          - tar -xzf "/tmp/${asset}" -C /tmp pq-doctor
          - /tmp/pq-doctor code . --fix
```

`--fix` shows the ordered plan; omit `--strict` for a source-only report where
runtime rows are `info`, or pair it with `pq-doctor scan`/`probe` that has a
real verdict (see the exit-status table above).

To download the binary yourself, check it the same way. Never install a tarball you haven't checked:

```yaml
      - name: Install pq-doctor (checked against SHA256SUMS)
        run: |
          base=https://github.com/fakiolinho/pq-doctor/releases/download/v0.65.3
          curl -sSfLO "$base/pq-doctor-x86_64-unknown-linux-musl.tar.gz"
          curl -sSfLO "$base/SHA256SUMS"
          sha256sum --check --ignore-missing SHA256SUMS
          tar -xzf pq-doctor-x86_64-unknown-linux-musl.tar.gz
          sudo install pq-doctor /usr/local/bin/
```

[Verify a download](../getting-started/verify.md) also covers build provenance (`gh attestation verify`).

## A post-quantum badge

A gate can publish a shields.io badge that says `passing · 94%`, `failing · 62%` or `no data`. Use the reusable workflow; it probes your targets, gates them, and writes `pq.json` to a `badges` branch:

```yaml
name: post-quantum
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:
jobs:
  pq:
    permissions:
      contents: write
    uses: fakiolinho/pq-doctor/.github/workflows/pq-badge.yml@v0.65.3
    with:
      targets: https://shop.example.com https://api.example.com
      # min-coverage: 90   # default 100
      # strict: true       # default true
      # label: post-quantum
      # version: 0.65.4    # default: the same release as the workflow
```

This section ships with `v0.65.3`: the reusable workflow is pinned to that tag, and `version` defaults to the same release. Pin `version` separately if you want a different scanner release.

```md
[![post-quantum](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/badges/pq.json)](https://github.com/OWNER/REPO/actions/workflows/post-quantum.yml)
```

The message is `passing` or `failing` plus `coverage.percent` (PQ rows out of judged rows, rounded down). `--strict` fails on a row that is not PQ ready; `--min-coverage` fails below the threshold; exit status 3 (nothing judged) is a yellow **no data**, not a pass. The publish step is skipped on pull requests, so a PR never updates the badge; call it from `schedule` or `workflow_dispatch`, not `pull_request_target`.

It contacts only the `targets` you pass, and treats them as trusted input: do not build `targets` from event data. The badge is only as honest as those targets: `probe` measures each service's TLS, so put the target in the badge's alt text and link the run. For an image, use `docker save ... | pq-doctor image - --strict` in your own job and publish the same JSON; for a host, run `scan` on that host. Pin `version` (default `0.65.4`) so a new release can't change the gate by itself. A private repository's `badges` branch is not readable by shields.io. Use a [workflow status badge](https://docs.github.com/en/actions/monitoring-and-troubleshooting-workflows/adding-a-workflow-status-badge), or publish the JSON somewhere public yourself.

## Signed attestations and policy gates

`pq-doctor attest` produces a scoped, PQ-signed handoff artifact; a later job can enforce a [verification policy](attestation.md#verification-policies-and-live-re-verification) before accepting it. Keep signing keys in CI secrets, materialize them with mode `0600`, and never echo them:

```yaml
      - name: Attest the release
        env:
          PQ_ED_KEY: ${{ secrets.PQ_ED_KEY }}
          PQ_MLDSA65_KEY: ${{ secrets.PQ_MLDSA65_KEY }}
        run: |
          umask 077
          printf '%s
' "$PQ_ED_KEY" > pq-signing.pem
          printf '%s
' "$PQ_MLDSA65_KEY" > pq-signing-mldsa65.pem
          pq-doctor attest . --no-host \
            --asset "${{ github.repository }}" \
            --supplier "${{ github.repository_owner }}" \
            --environment production \
            -o pq-attestation.zip \
            --sign-key pq-signing.pem --sign-pq-key pq-signing-mldsa65.pem
      - uses: actions/upload-artifact@v7
        with:
          name: pq-attestation
          path: pq-attestation.zip
```

Downstream, pin the operator, assessor and transparency keys in a `pq-doctor-policy/1` file and run `pq-doctor verify pq-attestation.zip --policy policy.json --key ... --assessor-key ... --transparency logged.json --transparency-key ...`; add `--live --online` to re-probe the attested targets. See [Post-quantum readiness attestations](attestation.md) for the formats and trust model.

## Check your images before they ship

Read the image you just built without running it: `docker save` streams it into [`pq-doctor image`](images.md), which judges its OpenSSL, runtimes and Go binaries from its layers. No registry, no container:

```yaml
      - name: PQ check of the image
        run: docker save my-app:${{ github.sha }} | pq-doctor image - --strict
```

Or run the host audit inside the image you just built, so a base image with old OpenSSL never reaches production. The Linux binary is static, so it runs in any image; mount the one you installed:

```yaml
      - name: PQ check inside the image
        run: |
          docker run --rm -v "$(command -v pq-doctor):/pq-doctor:ro" my-app:${{ github.sha }} \
            /pq-doctor scan --strict --brief --fix
```

[Docker](docker.md) has more ways: `pq-doctor docker` on a running container, or `COPY --from` in the Dockerfile.

## On the server: a weekly cron

```cron
# /etc/cron.d/pq-doctor
0 6 * * 1 root /usr/local/bin/pq-doctor scan --json > /var/log/pq-doctor.json 2> /var/log/pq-doctor.err
```

Keep stderr out of the JSON file: an error message in it would make the file unreadable for `jq` and `heal --from`. Then `pq-doctor heal --from /var/log/pq-doctor.json` gives the plan whenever you look.

To collect every machine's report in one place instead, `pq-doctor push` sends it to a fleet server that accepts pq-doctor JSON (for example Hammer Control); [Push reports to a fleet server](push.md) has cron, systemd timer and CI examples:

```cron
0 6 * * 1 root PQ_DOCTOR_TOKEN=... /usr/local/bin/pq-doctor push https://control.example/api/v1/reports
```

## GitHub code scanning (SARIF)

`--format sarif` writes SARIF 2.1.0, which GitHub code scanning reads: each row that is not PQ ready (`not_pq`) becomes an error alert, each partly ready or unknown row a warning, and PQ ready and info rows are left out. Each check is a rule whose help links to its [findings glossary](../reference/findings.md) entry, and each alert carries the row's [stable id](../reference/json.md#finding-ids) as its fingerprint, so an alert stays the same alert from run to run and closes when the row turns post-quantum.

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
      - uses: actions/checkout@v7
      - name: Install pq-doctor
        run: curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
      - name: Probe production
        run: pq-doctor probe --format sarif -o pq.sarif https://shop.example.com https://api.example.com
      - name: Upload to code scanning
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pq.sarif
          category: pq-doctor-probe
```

On a machine instead: `pq-doctor scan --format sarif -o pq.sarif`. There are no source files behind the alerts, so each one is placed on `pq-doctor/<scope>/<asset>` (line 1), with the asset and the row label as its logical location; give each machine or target list its own `category` (or `--asset`) so their alerts don't replace each other. Leave `--strict` off in this job, or run the upload with `if: always()`: an exit status of 2 would otherwise skip the upload.

## Kubernetes

The [Kubernetes guide](kubernetes.md) has a ready-made weekly CronJob that writes JSON to the pod log, ready for your log pipeline.

## Alerting on JSON

Every run with `--json` has the same shape ([JSON output](../reference/json.md), with a [JSON Schema](../reference/report.schema.json)). Each row has a stable `id`, and the report names the machine it ran on (`asset`, `hostname`, `machine_id`, `os`, `labels`), so a fleet tool can file it without a wrapper script. For example, to list what's red:

```bash
pq-doctor probe --json shop.example.com | jq -r '.findings[] | select(.status == "not_pq") | .layer'
```

To chart progress, keep `coverage` from each run (`percent` is `null` when nothing was judged):

```bash
pq-doctor scan --json | jq -c '{at: .generated_at_unix, coverage}'
```

To file reports from many machines, name them and label them:

```bash
pq-doctor scan --json --asset web-01 --asset-label env=prod --asset-label team=payments
```

For an issue or a PR, `--format markdown` prints a short summary and a table of every row.
