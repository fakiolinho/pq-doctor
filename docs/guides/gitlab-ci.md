# GitLab CI

Run one `pq-doctor audit` in a GitLab job: it scans the repository, probes the
live endpoints you declare, and gives one verdict and one fix plan. The alpine
image carries a shell; set the image inside the job (not at top level) and
clear its `pq-doctor` entrypoint with `entrypoint: [""]` so GitLab runs the
script instead of treating the binary as the container command.

```yaml
stages:
  - validate

pq-doctor:
  stage: validate
  image:
    name: ghcr.io/fakiolinho/pq-doctor:0.65.3-alpine
    entrypoint: [""]
  script:
    - >-
      pq-doctor audit . --no-host --strict --fix --color always
      --target https://example.com
      --target https://www.example.com
```

`--strict` exits 2 when a judged row is not PQ ready, and exits 3 when nothing
was judged or a declared target could not be tested (DNS failure, timeout,
connection refused, non-TLS reply, closed/reset, TLS alert). `--strict-partial`
also fails partly ready rows with exit 2. It ignores `info` rows.
`--allow-unreachable` restores the old behaviour of letting an unreachable
target pass, but never waives zero judged rows; `--fix` prints a plan and
changes nothing.

A host you do not control (for example a third-party status endpoint) can fail
your pipeline when its TLS changes. Keep those probes in a separate non-blocking
job and gate only the endpoints you own:

```yaml
third-party:
  stage: validate
  allow_failure: true
  image:
    name: ghcr.io/fakiolinho/pq-doctor:0.65.3-alpine
    entrypoint: [""]
  script:
    - pq-doctor probe --strict --color always https://status.example.net
```

Add a schedule to the endpoint job when you want to notice a third-party TLS
change without making every merge request wait for it.

If you download the release binary instead of using the image, verify it against
`SHA256SUMS` in the job; see [CI and monitoring](ci.md#gitlab-ci-and-bitbucket-pipelines).
