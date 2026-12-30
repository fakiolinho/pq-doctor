# Prometheus metrics

`--format prometheus` prints a snapshot of a report in Prometheus text exposition format (0.0.4), for a node_exporter textfile collector or an OpenMetrics-compatible scrape. pq-doctor opens no port, starts no daemon and makes no network calls; you schedule the command and scrape the file.

```bash
pq-doctor scan --format prometheus -o /var/lib/node_exporter/textfile_collector/pq_doctor.prom
pq-doctor merge reports/ --format prometheus -o pq_doctor_fleet.prom
pq-doctor diff before.json after.json --format prometheus
```

It works for every report command (`scan`, `probe`, `k8s`, `logs`, `heal`, ...), `merge`, and `diff`. `--format prometheus` is not available for `verify`, `verify-report`, `push` or with `--cbom`. For push-based collection, the same metric model can be sent over OTLP/HTTP with [`--otel-endpoint`](otlp.md).

## Metrics

| Metric | Type | Labels | Value |
|---|---|---|---|
| `pq_doctor_info` | gauge | `scope`, `asset`, `version`, `profile` | Always 1 |
| `pq_doctor_coverage_percent` | gauge | `scope`, `asset`, `profile` | Share of judged rows (pq, partial, not_pq) that are PQ ready, 0 to 100 (connections for `logs`). Absent when nothing was judged |
| `pq_doctor_rows` | gauge | `scope`, `asset`, `status` | Number of rows with `status`: `pq`, `partial`, `not_pq`, `unknown` or `info` |
| `pq_doctor_row` | gauge | `scope`, `asset`, `check`, `id`, `layer`, `status` | One sample per finding row, always 1 |

For `merge`, the fleet totals use `scope="fleet"` and `asset="fleet"`, and each merged asset gets its own `pq_doctor_info`, `pq_doctor_coverage_percent`, `pq_doctor_rows` and `pq_doctor_row` samples with its own `scope` and `asset`.

For `diff`:

| Metric | Type | Labels | Value |
|---|---|---|---|
| `pq_doctor_diff_changes` | gauge | `kind` | Count for `new`, `regressed`, `fixed`, `improved`, `changed`, `removed`, `unchanged` |
| `pq_doctor_diff_needs_attention` | gauge | | New rows that are not PQ ready plus regressions (`--fail-on-new` exits 2 when non-zero) |
| `pq_doctor_diff_change` | gauge | `kind`, `asset`, `check`, `id`, `layer`, `before`, `after` | One sample per changed row, always 1 (`before`/`after` are statuses or `none`) |

Label names are fixed. Label values are escaped for Prometheus (`\\`, `\"`, `\n`), other control characters become spaces, and values are capped at 256 characters with an ellipsis so a very long layer cannot make an unbounded metric line. Add `--redact` to pseudonymise assets, layers and other names before they become labels.

## Example queries

```promql
# Coverage per asset, warning under 70%
pq_doctor_coverage_percent < 70
# Rows not PQ ready on this host
pq_doctor_rows{scope="host",status=~"not_pq|partial"}
# Rows per check that need attention
sum by (check, status) (pq_doctor_row{status=~"not_pq|partial|unknown"})
# A regression gate fed from diff
pq_doctor_diff_needs_attention > 0
```

A scan report looks like this (abridged):

```text
# HELP pq_doctor_info Information about a pq-doctor report or fleet asset; the value is always 1.
# TYPE pq_doctor_info gauge
pq_doctor_info{scope="host",asset="web-01",version="0.65.3",profile="pq"} 1
# HELP pq_doctor_coverage_percent Share of judged rows (pq, partial, not_pq) that are PQ ready (0 to 100; connections for logs). Absent when nothing was judged.
# TYPE pq_doctor_coverage_percent gauge
pq_doctor_coverage_percent{scope="host",asset="web-01",profile="pq"} 54
# HELP pq_doctor_rows Number of rows by status for the report and, for a fleet, each asset.
# TYPE pq_doctor_rows gauge
pq_doctor_rows{scope="host",asset="web-01",status="pq"} 17
pq_doctor_rows{scope="host",asset="web-01",status="partial"} 2
pq_doctor_rows{scope="host",asset="web-01",status="not_pq"} 12
pq_doctor_rows{scope="host",asset="web-01",status="unknown"} 0
pq_doctor_rows{scope="host",asset="web-01",status="info"} 1
# HELP pq_doctor_row One sample per finding row (always 1), labelled by scope, asset, check, id, layer and status.
# TYPE pq_doctor_row gauge
pq_doctor_row{scope="host",asset="web-01",check="tls",id="tls:nginx-443",layer="tls nginx :443",status="not_pq"} 1
```

## Scheduling and exit status

`--format prometheus` is still an audit: `--strict`, `--min-coverage` and `--profile` keep their exit codes (2 for a failed gate, 3 for nothing judged), and the output is written even when the gate fails, so a textfile collector can record it. Write to a temporary file and move it into place to avoid scraping a partial file:

```bash
tmp=/var/lib/node_exporter/textfile_collector/pq_doctor.prom.tmp
pq-doctor scan --format prometheus -o "$tmp" || true
mv "$tmp" /var/lib/node_exporter/textfile_collector/pq_doctor.prom
```

`pq-doctor --plan --format prometheus` shows the command's reads and connections without running it.
