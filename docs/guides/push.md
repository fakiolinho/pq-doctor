# Push reports to a fleet server

`pq-doctor push` sends a JSON report to a fleet server that accepts pq-doctor JSON (for example Jackline Control), so every machine's results land in one place without a wrapper script. Without `--file` it scans this machine first, exactly as `pq-doctor scan` does, and sends that report; with `--file` it sends a report you saved earlier.

```bash
export PQ_DOCTOR_TOKEN=...        # the server's ingest token
pq-doctor push https://control.example/api/v1/reports --asset-label env=prod
```

```
Pushed web-01 to control.example (created)
Contacted: control.example:443 (push)
```

Run it again with nothing changed and a server that deduplicates answers `duplicate`, which is a success too:

```
Pushed web-01 to control.example (duplicate: already stored)
```

## What it contacts

`push` contacts only the URL you give, the way `probe` contacts only the targets you name. The scan inside it stays offline, exactly like `pq-doctor scan`: it connects only to this machine and infers the outbound rows from library versions. `--online` additionally turns on the scan's outbound checks (one HTTPS request per runtime to the trace URL, and the gh handshake), as it would for `scan --online`:

```bash
pq-doctor push --online https://control.example/api/v1/reports
```

```
Pushed web-01 to control.example (created)
Contacted: pq.cloudflareresearch.com:443 (outbound checks), control.example:443 (push)
```

The connection goes through the same [network gate](../reference/security.md#the-network-gate-and-air-gapped-mode) as every other one, and every run ends with the contact line, which names the server. [Air-gapped](air-gapped.md) machines refuse any server that isn't on this machine (`127.0.0.1`, `localhost`, one of its own addresses), whatever the flags, before scanning or reading anything:

```
pq-doctor: air-gapped by PQ_DOCTOR_NETWORK=off: refusing control.example:443 (push). ...
```

`--plan` shows what a push would read and contact, and whether the token is set (never its value):

```bash
pq-doctor push https://control.example/api/v1/reports --plan
```

## The token

The token comes from the `PQ_DOCTOR_TOKEN` environment variable only. There is no flag for it, so it never ends up in a process list, shell history or CI log, and pq-doctor never prints it: not in errors, not in `--plan`. Without it `push` exits 1 before anything is read or sent. Keep it where your scheduler keeps secrets: a root-only environment file for systemd, a CI secret, a Kubernetes Secret.

## Transport

- **HTTPS only.** TLS 1.3 or 1.2, with X25519MLKEM768 offered first. The server's certificate is checked against the Mozilla root certificates built into pq-doctor; add a private CA with `--ca ca.pem`. There is no option to skip the check. Plain `http://` is accepted only for a server on this machine, for testing.
- **One request.** A `POST` of the report as `application/json`, with `Authorization: Bearer <token>`. A report over 64 KiB is sent gzip-compressed (`Content-Encoding: gzip`). The asset name and labels travel inside the report (`asset`, `labels`), so name the machine with `--asset` and `--asset-label` when you scan.
- **No redirects.** A 3xx answer is an error naming where the server pointed, so the token goes only to the URL you gave.

## What the server says

| Answer | Result |
|---|---|
| 201 | `created`, exit 0 |
| 200 with `{"status":"duplicate"}` | `duplicate: already stored`, exit 0 |
| 401 | `token rejected (bad or revoked)`, exit 1 |
| 403 | `outside this token's label scope`, exit 1: the token may only file reports with certain labels |
| 413 | `report too large (server limit)`, exit 1 |
| 422 | The server's own `{"error": "..."}` message, exit 1 |
| 429 | Waits as `Retry-After` says (seconds or an HTTP date, at most 60 s) and tries once more; a second 429 exits 1 |
| Anything else | The status and the start of the body, exit 1 |

`push` reports delivery, not readiness: exit 0 means the server has the report, 1 means it doesn't. It takes no `--strict` or `--min-coverage`; run `pq-doctor scan --strict` separately when you want a gate. With `--json` it prints what was delivered:

```json
{
  "status": "created",
  "http_status": 201,
  "asset": "web-01",
  "url_host": "control.example"
}
```

## On a schedule

### cron

```cron
# /etc/cron.d/pq-doctor (mode 0600: it holds the token)
PQ_DOCTOR_TOKEN=...
0 6 * * 1 root /usr/local/bin/pq-doctor push https://control.example/api/v1/reports --asset-label env=prod 2>> /var/log/pq-doctor.err
```

### systemd timer

```ini
# /etc/systemd/system/pq-doctor-push.service
[Unit]
Description=pq-doctor scan, pushed to the fleet server
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
# PQ_DOCTOR_TOKEN=... in a root-only file (chmod 600)
EnvironmentFile=/etc/pq-doctor/push.env
ExecStart=/usr/local/bin/pq-doctor push https://control.example/api/v1/reports --asset-label env=prod
```

```ini
# /etc/systemd/system/pq-doctor-push.timer
[Unit]
Description=Weekly pq-doctor push

[Timer]
OnCalendar=Mon 06:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now pq-doctor-push.timer
```

`RandomizedDelaySec` spreads a fleet's pushes over an hour, so the server isn't asked for all of them at once.

### CI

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
        run: pq-doctor probe --json -o pq.json --asset prod-edge https://shop.example.com https://api.example.com
      - name: Push the report
        env:
          PQ_DOCTOR_TOKEN: ${{ secrets.PQ_DOCTOR_TOKEN }}
        run: pq-doctor push https://control.example/api/v1/reports --file pq.json
```

Any saved pq-doctor JSON report can be pushed this way, from any command: `probe`, `k8s`, `docker`, `pcap`. `--file -` reads it from stdin: `pq-doctor probe --json shop.example.com | pq-doctor push <URL> --file -`.
