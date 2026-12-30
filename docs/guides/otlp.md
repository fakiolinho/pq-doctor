# OTLP metrics export

`--otel-endpoint <URL>` sends a snapshot of a report's metrics to an OTLP/HTTP JSON collector (for example an OpenTelemetry Collector, or any OTLP/HTTP-compatible backend). It is **off by default**: without an endpoint (flag or `OTEL_EXPORTER_OTLP_ENDPOINT` environment variable), pq-doctor contacts nothing extra. It uses the same metric model as [`--format prometheus`](prometheus.md), pushes the payload once after the command's normal output, and links no OpenTelemetry SDK.

```bash
pq-doctor scan --otel-endpoint http://localhost:4318
pq-doctor probe example.com --otel-endpoint https://collector.example:4318
pq-doctor merge reports/ --otel-endpoint http://localhost:4318
pq-doctor diff before.json after.json --otel-endpoint https://collector.example:4318
```

It works for every report command (`scan`, `probe`, `k8s`, `logs`, `heal`, ...), `merge` and `diff`; it is not available for `verify`, `verify-report`, `push`, `completions`, `man` or `trace-server`. OTLP logs and traces are not emitted yet.

## Endpoint and environment variables

The endpoint is resolved in this order:

1. `--otel-endpoint <URL>`: a base URL; `/v1/metrics` is appended (unless it already ends in `/v1/metrics`).
2. `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`: a full metrics endpoint URL.
3. `OTEL_EXPORTER_OTLP_ENDPOINT`: a base URL; `/v1/metrics` is appended.

When the endpoint comes only from one of these environment variables, pq-doctor prints a one-line notice to stderr before exporting so an inherited OpenTelemetry setup is never silently contacted; pass `--otel-endpoint` explicitly or unset the variable to make the choice clear.

`https://` is used for remote collectors. Plain `http://` is accepted only for a collector on this machine (`localhost`, `127.0.0.1`, or this host's own address), for testing. Redirects are not followed and certificates are verified against the Mozilla roots.

Extra HTTP headers come from `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_METRICS_HEADERS` (comma-separated `key=value` pairs; values are percent-decoded; `Authorization` and `Host` in those variables are ignored). For a bearer token set `PQ_DOCTOR_OTEL_TOKEN` in the environment:

```bash
PQ_DOCTOR_OTEL_TOKEN="$COLLECTOR_TOKEN" pq-doctor scan --otel-endpoint https://collector.example:4318
```

Tokens and header values are never printed, never included in errors (a server echoing the token gets `[token]`), and never shown by `--plan`; `--plan` lists only the destination.

The request goes through the network gate as `OTLP metrics`: it is allowed by default like `push`, refused air-gapped for anything but this machine, and appears in the closing `Contacted:` line. `--redact` is applied before export, so pseudonymised reports send pseudonyms.

## Metrics

Every payload is OTLP/HTTP JSON (`resourceMetrics` with a single `pq-doctor` scope and gauges):

| Metric | Type | Data point attributes | Value |
|---|---|---|---|
| `pq_doctor_info` | gauge | | Always 1 |
| `pq_doctor_coverage_percent` | gauge | `scope`, `asset`, `profile` | Share of judged rows (pq, partial, not_pq) that are PQ ready, 0 to 100 (connections for `logs`). Absent when nothing was judged |
| `pq_doctor_rows` | gauge | `scope`, `asset`, `status` | Count for `pq`, `partial`, `not_pq`, `unknown`, `info` |
| `pq_doctor_row` | gauge | `scope`, `asset`, `check`, `id`, `layer`, `status` | One sample per finding row, always 1 |

Resource attributes are `service.name=pq-doctor`, `service.version`, `pq_doctor.asset`, `pq_doctor.scope` and `pq_doctor.profile`. A single report is one `resourceMetrics` entry. A `merge` fleet sends the fleet totals (`scope="fleet"`, `asset="fleet"` unless `--asset` named it) plus one `resourceMetrics` entry per merged asset with its own coverage and row counts. `diff` sends `pq_doctor_diff_changes{kind}`, `pq_doctor_diff_needs_attention` and `pq_doctor_diff_change{kind,asset,check,id,layer,before,after}`.

Data point attribute values are JSON strings, bounded at 256 characters with `…`; control characters become spaces. Bodies over 64 KiB are sent gzip-compressed (`Content-Encoding: gzip`) to `<endpoint>/v1/metrics` with `Content-Type: application/json`. A 2xx response means the collector accepted the snapshot; any other status, redirect, connection or certificate error makes the command exit 1 (after the normal report output). A 401 means the collector rejected the token.

`pq-doctor <command> --plan --otel-endpoint <url>` shows the destination without contacting it or printing any credential.
