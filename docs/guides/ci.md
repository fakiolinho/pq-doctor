# CI and monitoring

Fixes slip back: a new server from an old image, a config copied from a 2019 blog post, a provider that rolls back. `--strict` makes pq-doctor exit with status **2** when any row is not PQ, so it can gate a pipeline or wake someone up.

| Exit status | Meaning |
|---|---|
| 0 | Done; with `--strict`, nothing is not PQ |
| 1 | pq-doctor itself failed (bad arguments, unreadable file, no Kubernetes credentials) |
| 2 | `--strict` and at least one row is not PQ |

Partial and unknown rows don't fail `--strict`: they need a human decision, not a red build.

## GitHub Actions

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
        run: |
          curl -sSfL https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor-x86_64-unknown-linux-musl.tar.gz | tar -xz
          sudo install pq-doctor /usr/local/bin/
      - name: Probe production
        run: pq-doctor probe --strict --fix https://shop.example.com https://api.example.com
```

## Check your images before they ship

Run the host audit inside the image you just built, so a base image with old OpenSSL never reaches production:

```yaml
      - name: PQ check inside the image
        run: |
          docker run --rm -v "$PWD/pq-doctor:/pq-doctor:ro" my-app:${{ github.sha }} \
            /pq-doctor --strict --brief --fix
```

## On the server: a weekly cron

```cron
# /etc/cron.d/pq-doctor
0 6 * * 1 root /usr/local/bin/pq-doctor --json > /var/log/pq-doctor.json 2>&1
```

Then `pq-doctor heal --from /var/log/pq-doctor.json` gives the plan whenever you look.

## Kubernetes

The [Kubernetes guide](kubernetes.md) has a ready-made weekly CronJob that writes JSON to the pod log, ready for your log pipeline.

## Alerting on JSON

Every run with `--json` has the same shape ([JSON output](../reference/json.md)). For example, to list what's red:

```bash
pq-doctor probe --json shop.example.com | jq -r '.findings[] | select(.status == "not_pq") | .layer'
```
