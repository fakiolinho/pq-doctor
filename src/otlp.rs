//! `--otel-endpoint`: OPTIONAL OTLP/HTTP JSON metrics export.
//!
//! Off unless `--otel-endpoint` or the standard
//! `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT`
//! environment variables name an endpoint. The payload is OTLP/HTTP JSON
//! (`resourceMetrics` with gauges) built from the same metric model as
//! `--format prometheus`; no OpenTelemetry SDK is linked in.
//!
//! Endpoints are HTTPS only except for this machine (`http://localhost`),
//! go through the network gate as `Why::Otel` (air-gapped runs refuse
//! elsewhere), and never follow redirects. Tokens and headers come from the
//! environment only and are never printed.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::{json, Value};

use crate::diff::Diff;
use crate::fleet::Asset;
use crate::net::{self, Why};
use crate::push::{self, Response};
use crate::report::{Counts, Report, Status};

const MAX_ATTR_CHARS: usize = 256;
const MAX_HEADER_VALUE: usize = 4096;
const MAX_HEADERS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const STATUSES: [&str; 5] = ["pq", "partial", "not_pq", "unknown", "info"];

/// A resolved OTLP/HTTP endpoint, including the `/v1/metrics` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Endpoint {
    /// Parse `--otel-endpoint` (base URL: `/v1/metrics` is appended) or a
    /// full metrics endpoint URL from the standard env var (`base=false`).
    pub fn parse(raw: &str, base: bool) -> Result<Endpoint> {
        let url = raw.trim();
        if url.is_empty() {
            bail!("OTLP endpoint is empty");
        }
        if let Some(c) = url.chars().find(|c| !c.is_ascii_graphic()) {
            bail!("OTLP endpoint {url:?}: {c:?} is not allowed in it");
        }
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            bail!(
                "OTLP endpoint {url:?} must start with https:// (or http:// for a collector on this machine)"
            );
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let tail = &rest[end..];
        if authority.contains('@') {
            bail!("OTLP endpoint {url:?}: no user names or passwords in the URL");
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .with_context(|| format!("OTLP endpoint {url:?}: unclosed ["))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok(),
                None if after.is_empty() => Some(default_port),
                None => None,
            };
            (h.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()),
                None => (authority.to_string(), Some(default_port)),
            }
        };
        let port = port.with_context(|| format!("OTLP endpoint {url:?}: bad port"))?;
        if host.is_empty() || port == 0 {
            bail!("OTLP endpoint {url:?}: no host");
        }
        if !https && !net::is_local(&host) {
            bail!(
                "OTLP endpoint {url:?}: plain http:// is accepted only for a collector on this machine; use https://"
            );
        }
        if tail.contains(['?', '#']) {
            bail!("OTLP endpoint {url:?}: query strings and fragments are not supported");
        }
        let mut path = if tail.is_empty() {
            "/".to_string()
        } else {
            tail.to_string()
        };
        if base {
            if path == "/" {
                path = "/v1/metrics".into();
            } else if path.ends_with("/v1/metrics") {
            } else {
                path = format!("{}/v1/metrics", path.trim_end_matches('/'));
            }
        } else if path == "/" {
            path = "/v1/metrics".into();
        }
        Ok(Endpoint {
            https,
            host,
            port,
            path,
        })
    }

    fn uri(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.https { 443 } else { 80 };
        let port = if self.port == default {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        format!("{scheme}://{host}{port}{}", self.path)
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.https { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Is an endpoint configured by flag or by the standard environment vars?
pub fn configured(flag: Option<&str>) -> bool {
    if flag.is_some_and(|s| !s.trim().is_empty()) {
        return true;
    }
    [
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
}

/// Resolve the endpoint: `--otel-endpoint` (base URL), else
/// `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` (full URL), else
/// `OTEL_EXPORTER_OTLP_ENDPOINT` (base URL). None when not configured.
pub fn resolve(flag: Option<&str>) -> Result<Option<Endpoint>> {
    if let Some(f) = flag {
        let f = f.trim();
        if f.is_empty() {
            bail!("--otel-endpoint is empty");
        }
        return Ok(Some(Endpoint::parse(f, true)?));
    }
    if let Ok(v) = std::env::var("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") {
        let v = v.trim();
        if !v.is_empty() {
            return Endpoint::parse(v, false)
                .map(Some)
                .context("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT");
        }
    }
    if let Ok(v) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        let v = v.trim();
        if !v.is_empty() {
            return Endpoint::parse(v, true)
                .map(Some)
                .context("OTEL_EXPORTER_OTLP_ENDPOINT");
        }
    }
    Ok(None)
}

fn bounded(s: &str) -> String {
    let mut out = String::new();
    let mut cut = false;
    for (n, c) in s.chars().enumerate() {
        if n >= MAX_ATTR_CHARS - 1 {
            cut = true;
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    if cut {
        out.push('…');
    }
    out
}

fn attr(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": bounded(value) } })
}

fn dp(attrs: &[(&str, &str)], value: u64, time: &str) -> Value {
    let mut o = serde_json::Map::new();
    if !attrs.is_empty() {
        o.insert(
            "attributes".into(),
            Value::Array(attrs.iter().map(|(k, v)| attr(k, v)).collect()),
        );
    }
    o.insert("asInt".into(), Value::String(value.to_string()));
    o.insert("timeUnixNano".into(), Value::String(time.into()));
    Value::Object(o)
}

fn gauge(name: &str, description: &str, points: Vec<Value>) -> Value {
    json!({
        "name": name,
        "description": description,
        "unit": "1",
        "gauge": { "dataPoints": points }
    })
}

fn count_for(c: &Counts, status: &str) -> u64 {
    match status {
        "pq" => c.pq,
        "partial" => c.partial,
        "not_pq" => c.not_pq,
        "unknown" => c.unknown,
        _ => c.info,
    }
}

fn status_key(s: Status) -> &'static str {
    match s {
        Status::Pq => "pq",
        Status::Partial => "partial",
        Status::NotPq => "not_pq",
        Status::Unknown => "unknown",
        Status::Info => "info",
    }
}

fn now_nanos() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().to_string())
        .unwrap_or_else(|_| "0".into())
}

fn resource(update: &[(&str, &str)], metrics: Vec<Value>) -> Value {
    let attrs: Vec<Value> = update.iter().map(|(k, v)| attr(k, v)).collect();
    json!({
        "resource": { "attributes": attrs },
        "scopeMetrics": [{
            "scope": { "name": "pq-doctor", "version": env!("CARGO_PKG_VERSION") },
            "metrics": metrics
        }]
    })
}

struct RowAttrs<'a> {
    scope: &'a str,
    asset: &'a str,
    check: &'a str,
    id: &'a str,
    layer: &'a str,
    status: &'a str,
}

fn metrics_for(
    scope: &str,
    asset: &str,
    profile: &str,
    coverage: Option<u8>,
    counts: &Counts,
    rows: Option<&[RowAttrs<'_>]>,
    time: &str,
) -> Vec<Value> {
    let mut metrics = vec![gauge(
        "pq_doctor_info",
        "Information about a pq-doctor report or fleet asset; the value is always 1.",
        vec![dp(&[], 1, time)],
    )];
    if let Some(p) = coverage {
        metrics.push(gauge(
            "pq_doctor_coverage_percent",
            "Share of judged rows that are PQ ready (0 to 100; connections for logs). Absent when nothing was judged.",
            vec![dp(&[("scope", scope), ("asset", asset), ("profile", profile)], p.into(), time)],
        ));
    }
    let mut counts_points = Vec::new();
    for s in STATUSES {
        counts_points.push(dp(
            &[("scope", scope), ("asset", asset), ("status", s)],
            count_for(counts, s),
            time,
        ));
    }
    metrics.push(gauge(
        "pq_doctor_rows",
        "Number of rows by status for the report and, for a fleet, each asset.",
        counts_points,
    ));
    if let Some(rows) = rows.filter(|r| !r.is_empty()) {
        let points: Vec<Value> = rows
            .iter()
            .map(|r| {
                dp(
                    &[
                        ("scope", r.scope),
                        ("asset", r.asset),
                        ("check", r.check),
                        ("id", r.id),
                        ("layer", r.layer),
                        ("status", r.status),
                    ],
                    1,
                    time,
                )
            })
            .collect();
        metrics.push(gauge(
            "pq_doctor_row",
            "One sample per finding row (always 1), labelled by scope, asset, check, id, layer and status.",
            points,
        ));
    }
    metrics
}

/// Build an OTLP/HTTP JSON MetricsData payload for a report (or a fleet
/// report with `assets`).
pub fn report_value(r: &Report, assets: &[Asset]) -> Value {
    let time = now_nanos();
    let scope = r.scope.as_str();
    let asset = r.identity.asset.as_str();
    let profile = r.profile.as_str();
    let mut rows: Vec<RowAttrs<'_>> = Vec::new();
    for f in &r.findings {
        let row_asset = if f.asset.is_empty() {
            asset
        } else {
            f.asset.as_str()
        };
        let row_scope = assets
            .iter()
            .find(|a| a.asset == row_asset)
            .map(|a| a.scope.as_str())
            .unwrap_or(scope);
        let check = if f.check.is_empty() {
            crate::report::check_for_layer(&f.layer)
        } else {
            f.check.as_str()
        };
        rows.push(RowAttrs {
            scope: row_scope,
            asset: row_asset,
            check,
            id: &f.id,
            layer: &f.layer,
            status: status_key(f.status),
        });
    }
    let mut groups = vec![resource(
        &[
            ("service.name", "pq-doctor"),
            ("service.version", r.version),
            ("pq_doctor.asset", asset),
            ("pq_doctor.scope", scope),
            ("pq_doctor.profile", profile),
        ],
        metrics_for(
            scope,
            asset,
            profile,
            r.coverage.percent,
            &r.counts,
            Some(&rows),
            &time,
        ),
    )];
    for a in assets {
        groups.push(resource(
            &[
                ("service.name", "pq-doctor"),
                ("service.version", &a.version),
                ("pq_doctor.asset", &a.asset),
                ("pq_doctor.scope", &a.scope),
                ("pq_doctor.profile", &a.profile),
            ],
            metrics_for(
                &a.scope,
                &a.asset,
                &a.profile,
                a.coverage.percent,
                &a.counts,
                None,
                &time,
            ),
        ));
    }
    json!({ "resourceMetrics": groups })
}

/// Build an OTLP/HTTP JSON MetricsData payload for a `diff` document.
pub fn diff_value(d: &Diff) -> Value {
    let time = now_nanos();
    let mut metrics = Vec::new();
    let mut changes = Vec::new();
    let s = &d.summary;
    for (kind, n) in [
        ("new", s.new),
        ("regressed", s.regressed),
        ("fixed", s.fixed),
        ("improved", s.improved),
        ("changed", s.changed),
        ("removed", s.removed),
        ("unchanged", s.unchanged),
    ] {
        changes.push(dp(&[("kind", kind)], n, &time));
    }
    metrics.push(gauge(
        "pq_doctor_diff_changes",
        "Number of rows in each diff change class.",
        changes,
    ));
    metrics.push(gauge(
        "pq_doctor_diff_needs_attention",
        "New rows that are not PQ ready plus regressions; --fail-on-new exits 2 on these.",
        vec![dp(&[], s.needs_attention, &time)],
    ));
    let mut change_points = Vec::new();
    for c in &d.changes {
        let before = c
            .before
            .as_ref()
            .map(|x| status_key(x.status))
            .unwrap_or("none");
        let after = c
            .after
            .as_ref()
            .map(|x| status_key(x.status))
            .unwrap_or("none");
        change_points.push(dp(
            &[
                ("kind", c.kind),
                ("asset", &c.asset),
                ("check", &c.check),
                ("id", &c.id),
                ("layer", &c.layer),
                ("before", before),
                ("after", after),
            ],
            1,
            &time,
        ));
    }
    metrics.push(gauge(
        "pq_doctor_diff_change",
        "One sample per changed row (always 1), labelled by kind, asset, check, id, layer and before/after status.",
        change_points,
    ));
    json!({
        "resourceMetrics": [resource(
            &[
                ("service.name", "pq-doctor"),
                ("service.version", d.version),
                ("pq_doctor.asset", &d.after.asset),
                ("pq_doctor.scope", "diff"),
                ("pq_doctor.profile", &d.after.profile),
            ],
            metrics,
        )]
    })
}

fn decode_percent(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                bail!("bad percent escape in header value");
            }
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                bail!("bad percent escape in header value");
            };
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| anyhow!("header value is not UTF-8"))
}

fn set_header(headers: &mut Vec<(String, String)>, key: &str, value: String) {
    if let Some(h) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
    {
        h.1 = value;
    } else {
        headers.push((key.to_string(), value));
    }
}

fn parse_header_var(var: &str, headers: &mut Vec<(String, String)>) -> Result<()> {
    let Ok(raw) = std::env::var(var) else {
        return Ok(());
    };
    if raw.trim().is_empty() {
        return Ok(());
    }
    for pair in raw.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            bail!("{var}: expected comma-separated key=value pairs");
        };
        let k = k.trim();
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            bail!("{var}: invalid header name");
        }
        if k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("host") {
            // Authorization is handled by PQ_DOCTOR_OTEL_TOKEN; Host is set by us.
            continue;
        }
        if matches!(
            k.to_ascii_lowercase().as_str(),
            "content-length"
                | "transfer-encoding"
                | "connection"
                | "trailer"
                | "te"
                | "upgrade"
                | "keep-alive"
                | "proxy-connection"
        ) {
            bail!("{var}: header {k} is not allowed (message framing is controlled by pq-doctor)");
        }
        let value = decode_percent(v.trim()).with_context(|| format!("{var}: header {k}"))?;
        if value.len() > MAX_HEADER_VALUE || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("{var}: header {k} has a control character or is too long");
        }
        if headers.len() >= MAX_HEADERS && !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
            bail!("{var}: too many headers (max {MAX_HEADERS})");
        }
        set_header(headers, k, value);
    }
    Ok(())
}

fn request_headers() -> Result<(Vec<(String, String)>, String)> {
    let mut headers = Vec::new();
    parse_header_var("OTEL_EXPORTER_OTLP_HEADERS", &mut headers)?;
    parse_header_var("OTEL_EXPORTER_OTLP_METRICS_HEADERS", &mut headers)?;
    let token = match std::env::var("PQ_DOCTOR_OTEL_TOKEN") {
        Ok(t) => {
            let t = t.trim().to_string();
            if !t.is_empty() && t.chars().any(|c| !c.is_ascii_graphic()) {
                bail!("PQ_DOCTOR_OTEL_TOKEN has spaces or non-ASCII characters");
            }
            t
        }
        Err(_) => String::new(),
    };
    if !token.is_empty() {
        set_header(&mut headers, "Authorization", format!("Bearer {token}"));
    }
    Ok((headers, token))
}

trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

fn redact(s: &str, token: &str, headers: &[(String, String)]) -> String {
    let mut out = if token.is_empty() {
        s.to_string()
    } else {
        s.replace(token, "[token]")
    };
    for (name, value) in headers {
        if value.len() >= 3 && !name.eq_ignore_ascii_case("authorization") {
            out = out.replace(value, &format!("[{name}]"));
        }
    }
    out
}

fn clean(s: &str, max: usize) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    match one.char_indices().nth(max) {
        Some((i, _)) => format!("{}...", &one[..i]),
        None => one,
    }
}

fn head(ep: &Endpoint, headers: &[(String, String)], len: usize, gzip: bool) -> String {
    let mut h =
        format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pq-doctor/{}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\n{}Content-Length: {len}\r\nConnection: close\r\n",
        ep.path,
        ep.host_header(),
        env!("CARGO_PKG_VERSION"),
        if gzip { "Content-Encoding: gzip\r\n" } else { "" }
    );
    for (k, v) in headers {
        let _ = write!(h, "{k}: {v}\r\n");
    }
    h.push_str("\r\n");
    h
}

fn send(ep: &Endpoint, payload: &[u8], timeout: Duration) -> Result<()> {
    let (headers, token) = request_headers()?;
    let redact_msg = |s: &str| redact(s, &token, &headers);
    let (body, gzip) = push::encode(payload)?;
    let cfg: Arc<ClientConfig> = push::tls_config(None)?;
    let sock = {
        let _p = net::purpose(Why::Otel);
        crate::tls::connect(&ep.host, ep.port, timeout).map_err(|e| {
            anyhow!(
                "OTLP export to {}: {}",
                ep.uri(),
                redact_msg(&format!("{e:#}"))
            )
        })?
    };
    sock.set_read_timeout(Some(IO_TIMEOUT.max(timeout)))?;
    sock.set_write_timeout(Some(IO_TIMEOUT.max(timeout)))?;
    let mut conn: Box<dyn Conn> = if ep.https {
        let name = ServerName::try_from(ep.host.clone())
            .with_context(|| format!("{:?} is not a valid server name", ep.host))?;
        let c = ClientConnection::new(cfg, name).context("starting TLS")?;
        let mut s = StreamOwned::new(c, sock);
        while s.conn.is_handshaking() {
            s.conn
                .complete_io(&mut crate::tls::NoIntr(&mut s.sock))
                .map_err(|e| {
                    anyhow!(
                        "OTLP export to {}: TLS handshake: {}",
                        ep.uri(),
                        redact_msg(&format!("{e:#}"))
                    )
                })?;
        }
        Box::new(s)
    } else {
        Box::new(sock)
    };
    conn.write_all(head(ep, &headers, body.len(), gzip).as_bytes())
        .context("sending the OTLP request")?;
    conn.write_all(&body).context("sending the OTLP request")?;
    conn.flush()?;
    let resp: Response = push::read_response(&mut conn).map_err(|e| {
        anyhow!(
            "OTLP export to {}: {}",
            ep.uri(),
            redact_msg(&format!("{e:#}"))
        )
    })?;
    let resp_body = String::from_utf8_lossy(&resp.body);
    let clean_body = clean(&redact_msg(&resp_body), 300);
    if !(200..300).contains(&resp.status) {
        bail!(
            "OTLP export to {}: collector answered HTTP {}{}",
            ep.uri(),
            resp.status,
            if clean_body.is_empty() {
                String::new()
            } else {
                format!(": {clean_body}")
            }
        );
    }
    Ok(())
}

fn export(flag: Option<&str>, timeout: Duration, value: &Value) -> Result<()> {
    let Some(ep) = resolve(flag)? else {
        return Ok(());
    };
    if flag.is_none() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            eprintln!(
                "pq-doctor: exporting OTLP metrics because OTEL_EXPORTER_OTLP_METRICS_ENDPOINT or OTEL_EXPORTER_OTLP_ENDPOINT is set; pass --otel-endpoint explicitly or unset it to disable"
            );
        }
    }
    let payload = serde_json::to_vec(value)?;
    send(&ep, &payload, timeout)
}

/// Send OTLP/HTTP JSON metrics for a report (and fleet assets, when any).
pub fn export_report(
    flag: Option<&str>,
    timeout: Duration,
    r: &Report,
    assets: &[Asset],
) -> Result<()> {
    if !configured(flag) {
        return Ok(());
    }
    export(flag, timeout, &report_value(r, assets))
}

/// Send OTLP/HTTP JSON metrics for a `diff` document.
pub fn export_diff(flag: Option<&str>, timeout: Duration, d: &Diff) -> Result<()> {
    if !configured(flag) {
        return Ok(());
    }
    export(flag, timeout, &diff_value(d))
}

/// One `--plan` outbound line for an OTLP destination, or `None` when no
/// endpoint is configured.
pub fn plan_line(flag: Option<&str>, airgapped: bool) -> Result<Option<String>> {
    let Some(ep) = resolve(flag)? else {
        return Ok(None);
    };
    let refused = airgapped && !net::is_local(&ep.host);
    Ok(Some(format!(
        "{}{}: OTLP/HTTP JSON metrics POST",
        if refused {
            "REFUSED (air-gapped): "
        } else {
            ""
        },
        ep.uri()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::report::{Coverage, Finding};
    use std::collections::BTreeMap;

    fn report_with(findings: Vec<Finding>) -> Report {
        let counts = Counts::of(&findings);
        let coverage = Coverage::of(&findings);
        let mut r = Report::new(
            "host",
            findings,
            coverage,
            None,
            Identity {
                asset: "web-01".into(),
                hostname: "web-01".into(),
                machine_id: None,
                os: "Ubuntu 24.04".into(),
                labels: BTreeMap::new(),
            },
            1,
        );
        r.counts = counts;
        r
    }

    #[test]
    fn endpoint_paths_and_security() {
        let ep = Endpoint::parse("http://localhost:4318", true).unwrap();
        assert_eq!(ep.path, "/v1/metrics");
        assert_eq!(ep.uri(), "http://localhost:4318/v1/metrics");
        let ep = Endpoint::parse("https://collector.example/otlp/", true).unwrap();
        assert_eq!(ep.path, "/otlp/v1/metrics");
        let ep = Endpoint::parse("https://collector.example", true).unwrap();
        assert_eq!(ep.path, "/v1/metrics");
        let ep = Endpoint::parse("https://collector.example/custom", false).unwrap();
        assert_eq!(ep.path, "/custom");
        assert!(Endpoint::parse("http://collector.example:4318", true).is_err());
        assert!(Endpoint::parse("https://user:pass@collector.example", true).is_err());
        assert!(Endpoint::parse("ftp://collector.example", true).is_err());
    }

    #[test]
    fn payload_has_resource_metrics_and_gauges() {
        let mut f = Finding::new("tls example:443", Status::NotPq, "classical");
        f.id = "tls:example-443".into();
        f.check = "tls".into();
        let r = report_with(vec![f]);
        let v = report_value(&r, &[]);
        let rm = &v["resourceMetrics"][0];
        let attrs = rm["resource"]["attributes"].as_array().unwrap();
        assert!(attrs
            .iter()
            .any(|a| a["key"] == "service.name" && a["value"]["stringValue"] == "pq-doctor"));
        assert!(attrs
            .iter()
            .any(|a| a["key"] == "pq_doctor.asset" && a["value"]["stringValue"] == "web-01"));
        let metrics = rm["scopeMetrics"][0]["metrics"].as_array().unwrap();
        let names: Vec<&str> = metrics
            .iter()
            .map(|m| m["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "pq_doctor_info",
                "pq_doctor_coverage_percent",
                "pq_doctor_rows",
                "pq_doctor_row"
            ]
        );
        let coverage = &metrics[1]["gauge"]["dataPoints"][0];
        assert_eq!(coverage["asInt"], "0");
        let rows = &metrics[2]["gauge"]["dataPoints"];
        assert_eq!(rows.as_array().unwrap().len(), 5);
        assert!(rows.as_array().unwrap().iter().any(|p| p["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["key"] == "status" && a["value"]["stringValue"] == "not_pq")
            && p["asInt"] == "1"));
    }

    #[test]
    fn diff_payload_has_change_metrics() {
        let mut f = Finding::new("a", Status::Pq, "pq");
        f.id = "tls:a".into();
        f.check = "tls".into();
        let before = crate::diff::Input {
            version: "0.20.1".into(),
            generated_at_unix: 1,
            scope: "host".into(),
            asset: "web-01".into(),
            hostname: "web-01".into(),
            os: "Ubuntu".into(),
            profile: "pq".into(),
            findings: vec![f],
        };
        let mut g = Finding::new("a", Status::NotPq, "classical");
        g.id = "tls:a".into();
        g.check = "tls".into();
        let after = crate::diff::Input {
            findings: vec![g],
            generated_at_unix: 2,
            ..before.clone()
        };
        let d = crate::diff::build(before, after);
        let v = diff_value(&d);
        let metrics = v["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert_eq!(
            metrics
                .iter()
                .map(|m| m["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "pq_doctor_diff_changes",
                "pq_doctor_diff_needs_attention",
                "pq_doctor_diff_change"
            ]
        );
        assert_eq!(metrics[1]["gauge"]["dataPoints"][0]["asInt"], "1");
    }

    #[test]
    fn attribute_values_are_bounded_and_clean() {
        let long = format!("a\n\"{}", "x".repeat(400));
        let b = bounded(&long);
        assert!(b.chars().count() <= MAX_ATTR_CHARS);
        assert!(!b.contains('\n'));
        assert!(b.ends_with('…'));
    }
}
