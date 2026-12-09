# CI and monitoring

Fixes slip back: a new server from an old image, a config copied from a 2019 blog post, a provider that rolls back. `--strict` makes pq-doctor exit with status **2** when any row is not PQ ready, and **3** when there was nothing to judge, so it can gate a pipeline or wake someone up.

Not there yet? Gate on progress instead: `--min-coverage <PERCENT>` exits **2** when fewer than that share of the judged rows are PQ ready, and **3** when there was nothing to judge, so coverage can't slide back while you work through the rest:

```bash
pq-doctor scan --min-coverage 80
```

Coverage is the verdict line's "17 of 31 layers PQ ready (54%)": partly ready counts as not yet PQ ready, info rows are left out, and the percentage is rounded down. It is a count, not a score ([why](../concepts/how-it-works.md#why-coverage-and-not-a-score)). Raise the threshold as you fix rows, and switch to `--strict` when you reach zero red rows; the two work together too.

| Exit status | Meaning |
|---|---|
| 0 | Done; with `--strict`, nothing is not PQ ready; with `--min-coverage`, coverage is at or above the threshold |
| 1 | pq-doctor itself failed (bad arguments, an option the command doesn't take, unreadable file, no Kubernetes credentials) |
| 2 | `--strict` and at least one row is not PQ ready, or coverage below `--min-coverage` |
| 3 | `--strict` or `--min-coverage`, and nothing to judge: no row has a verdict (a log without `$ssl_curve`, a capture without handshakes) |

Partial, unknown and info rows don't fail `--strict`: they need a human decision, not a red build. A typo in a flag exits 1, never 2, and a gate that saw nothing exits 3 instead of passing; treat anything but 0 as a failed gate.

## GitHub Actions

The [composite action](github-action.md) installs a pinned version and runs one
command, so the workflow doesn't need its own install step:

```yaml
      - uses: fakiolinho/pq-doctor@v0.19.0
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

`install.sh` checks the download against the release's `SHA256SUMS` before installing it. Pin a version with `PQ_DOCTOR_VERSION=0.18.0` (put it before `sh`) so a new release can't change a build by itself.

To download the binary yourself, check it the same way. Never install a tarball you haven't checked:

```yaml
      - name: Install pq-doctor (checked against SHA256SUMS)
        run: |
          base=https://github.com/fakiolinho/pq-doctor/releases/download/v0.18.0
          curl -sSfLO "$base/pq-doctor-x86_64-unknown-linux-musl.tar.gz"
          curl -sSfLO "$base/SHA256SUMS"
          sha256sum --check --ignore-missing SHA256SUMS
          tar -xzf pq-doctor-x86_64-unknown-linux-musl.tar.gz
          sudo install pq-doctor /usr/local/bin/
```

[Verify a download](../getting-started/verify.md) also covers build provenance (`gh attestation verify`).

## A post-quantum badge

A gate can publish a shields.io badge that says `passing`, `failing` or `no data`. Use the reusable workflow; it probes your targets, gates them, and writes `pq.json` to a `badges` branch:

```yaml
name: post-quantum
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:
jobs:
  pq:
    permissions:
      contents: write
    uses: fakiolinho/pq-doctor/.github/workflows/pq-badge.yml@v0.19.0
    with:
      targets: https://shop.example.com https://api.example.com
      # min-coverage: 90   # default 100
      # strict: true       # default true
      # label: post-quantum
      # version: 0.19.0    # default: the same release as the workflow
```

This section ships with `v0.19.0`: the reusable workflow is pinned to that tag, and `version` defaults to the same release. Pin `version` separately if you want a different scanner release.

```md
[![post-quantum](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/badges/pq.json)](https://github.com/OWNER/REPO/actions/workflows/post-quantum.yml)
```

The message is binary: `passing` only when every judged row is PQ ready, otherwise `failing`. Coverage (PQ rows out of judged rows) stays in the report for remediation; it is not a security grade, so it is not shown on the badge. `--strict` fails on a row that is not PQ ready; `--min-coverage` fails below the threshold; exit status 3 (nothing judged) is a yellow **no data**, not a pass. The publish step is skipped on pull requests, so a PR never updates the badge; call it from `schedule` or `workflow_dispatch`, not `pull_request_target`.

It contacts only the `targets` you pass, and treats them as trusted input: do not build `targets` from event data. The badge is only as honest as those targets: `probe` measures each service's TLS, so put the target in the badge's alt text and link the run. For an image, use `docker save ... | pq-doctor image - --strict` in your own job and publish the same JSON; for a host, run `scan` on that host. Pin `version` (default `0.19.0`) so a new release can't change the gate by itself. A private repository's `badges` branch is not readable by shields.io. Use a [workflow status badge](https://docs.github.com/en/actions/monitoring-and-troubleshooting-workflows/adding-a-workflow-status-badge), or publish the JSON somewhere public yourself.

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

To collect every machine's report in one place instead, `pq-doctor push` sends it to a fleet server that accepts pq-doctor JSON (for example Jackline Control); [Push reports to a fleet server](push.md) has cron, systemd timer and CI examples:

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
