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
    name: ghcr.io/fakiolinho/pq-doctor:0.65.0-alpine
    entrypoint: [""]
  script:
    - >-
      pq-doctor audit . --no-host --strict --fix --color always
      --target https://mariosfakiolas.com
      --target https://www.mariosfakiolas.com
      --target https://mfakiolas.substack.com
```

`--strict` exits 2 when a judged row is not PQ ready and 3 when nothing was
judged; it ignores `info` rows. `--fix` prints a plan and changes nothing.

A host you do not control (for example a third-party feed) can fail your
pipeline when its TLS changes. Keep those probes in a separate non-blocking job
and gate only the endpoints you own:

```yaml
third-party:
  stage: validate
  allow_failure: true
  image:
    name: ghcr.io/fakiolinho/pq-doctor:0.65.0-alpine
    entrypoint: [""]
  script:
    - pq-doctor probe --strict --color always https://mfakiolas.substack.com
```

If you download the release binary instead of using the image, verify it against
`SHA256SUMS` in the job; see [CI and monitoring](ci.md#gitlab-ci-and-bitbucket-pipelines).
