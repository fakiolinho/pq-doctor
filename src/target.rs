//! Endpoints to probe, from the command line or from discovery, and how each
//! one turns into a finding.

use std::time::Duration;

use anyhow::{bail, Result};

use crate::host;
use crate::report::{Finding, Status};
use crate::ssh;
use crate::tls::{self, StartTls};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tls(StartTls),
    Ssh,
    /// A service that may or may not have TLS on (Redis, MongoDB,
    /// Elasticsearch, ...): a failed handshake is reported as plaintext.
    MaybeTls(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    /// Row label; defaults to `<kind> host:port`.
    pub label: Option<String>,
    /// SNI to send; defaults to the host.
    pub sni: Option<String>,
}

impl Target {
    pub fn new(kind: Kind, host: impl Into<String>, port: u16) -> Self {
        Target {
            kind,
            host: host.into(),
            port,
            label: None,
            sni: None,
        }
    }

    pub fn label(&self) -> String {
        if let Some(l) = &self.label {
            return l.clone();
        }
        let name = match self.kind {
            Kind::Ssh => "ssh",
            Kind::MaybeTls(name) => name,
            Kind::Tls(StartTls::None) => "tls",
            Kind::Tls(StartTls::Postgres) => "postgres",
            Kind::Tls(StartTls::Smtp) => "smtp",
            Kind::Tls(StartTls::Rdp) => "rdp",
            Kind::Tls(StartTls::Mysql) => "mysql",
        };
        format!("{name} {}:{}", self.host, self.port)
    }
}

/// Guess what a port speaks from its number (and, from Kubernetes, its name).
/// `None` means plaintext or unknown: not worth a TLS probe by default.
pub fn kind_for_port(port: u16, name: &str) -> Option<Kind> {
    let n = name.to_ascii_lowercase();
    let has = |s: &str| n.contains(s);
    Some(match port {
        22 => Kind::Ssh,
        3389 => Kind::Tls(StartTls::Rdp),
        5432 => Kind::Tls(StartTls::Postgres),
        25 | 587 => Kind::Tls(StartTls::Smtp),
        3306 => Kind::Tls(StartTls::Mysql),
        6379 | 6380 => Kind::MaybeTls("redis"),
        27017..=27019 => Kind::MaybeTls("mongodb"),
        9200 => Kind::MaybeTls("elasticsearch"),
        5601 => Kind::MaybeTls("kibana"),
        7700 => Kind::MaybeTls("meilisearch"),
        4317 | 4318 => Kind::MaybeTls("otlp"),
        // Always TLS: HTTPS, SMTPS, LDAPS, IMAPS, POP3S, Docker API, AMQPS,
        // Kubernetes API, Kafka TLS, SIP over TLS, TURN over TLS, SIP/WebRTC
        // over secure WebSockets (7443, Asterisk 8089), MQTTS, etcd, kubelet,
        // Swarm managers.
        443 | 465 | 636 | 993 | 995 | 2376 | 2377 | 2379 | 2380 | 5061 | 5349 | 5671 | 6443
        | 7443 | 8089 | 8443 | 8883 | 9093 | 9443 | 10250 => Kind::Tls(StartTls::None),
        _ if has("ssh") => Kind::Ssh,
        _ if has("postgres") => Kind::Tls(StartTls::Postgres),
        _ if has("mysql") || has("mariadb") => Kind::Tls(StartTls::Mysql),
        _ if has("redis") || has("valkey") => Kind::MaybeTls("redis"),
        _ if has("mongo") => Kind::MaybeTls("mongodb"),
        _ if has("elastic") || has("opensearch") => Kind::MaybeTls("elasticsearch"),
        _ if has("kibana") => Kind::MaybeTls("kibana"),
        _ if has("grafana") => Kind::MaybeTls("grafana"),
        _ if has("meili") => Kind::MaybeTls("meilisearch"),
        _ if has("otlp") => Kind::MaybeTls("otlp"),
        _ if has("kafka") => Kind::MaybeTls("kafka"),
        _ if has("sips") || has("sip-tls") || has("turns") || has("sip-wss") => {
            Kind::Tls(StartTls::None)
        }
        _ if has("https") || has("tls") || has("grpcs") || has("ssl") || has("wss") => {
            Kind::Tls(StartTls::None)
        }
        _ => return None,
    })
}

fn split_host_port(s: &str) -> Result<(String, Option<u16>)> {
    let s = s.trim_end_matches('/');
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("bad IPv6 literal"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse()?),
            None if after.is_empty() => None,
            None => bail!("bad target {s}"),
        };
        return Ok((h.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Ok((h.to_string(), Some(p.parse()?))),
        _ => Ok((s.to_string(), None)),
    }
}

/// Targets from a list file: one per line; text after `#` and blank lines
/// are ignored, so lists can be commented and grouped.
pub fn targets_from_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// `host[:port]`, `https://`, `tls://`, `ssh://`, `postgres://`, `mysql://`,
/// `smtp://`, `redis://`, `rediss://`.
pub fn parse_target(t: &str) -> Result<Target> {
    let (scheme, rest) = match t.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, t),
    };
    // Drop any path.
    let rest = rest.split('/').next().unwrap_or(rest);
    let (host, port) = split_host_port(rest)?;
    if host.is_empty() {
        bail!("missing host in {t}");
    }
    let (kind, default_port) = match scheme.as_deref() {
        Some("https") | Some("tls") => (Kind::Tls(StartTls::None), 443),
        Some("ssh") => (Kind::Ssh, 22),
        Some("postgres") | Some("postgresql") | Some("pg") => (Kind::Tls(StartTls::Postgres), 5432),
        Some("smtp") => (Kind::Tls(StartTls::Smtp), 25),
        Some("redis") | Some("rediss") => (Kind::MaybeTls("redis"), 6379),
        Some("mongodb") => (Kind::MaybeTls("mongodb"), 27017),
        Some("sips") => (Kind::Tls(StartTls::None), 5061),
        Some("wss") => (Kind::Tls(StartTls::None), 443),
        Some("turns") => (Kind::Tls(StartTls::None), 5349),
        Some("rdp") => (Kind::Tls(StartTls::Rdp), 3389),
        Some("mysql") | Some("mariadb") => (Kind::Tls(StartTls::Mysql), 3306),
        Some(other) => bail!("unknown scheme {other}://"),
        None => match port.and_then(|p| kind_for_port(p, "")) {
            Some(k) => (k, port.unwrap_or(443)),
            None => (Kind::Tls(StartTls::None), 443),
        },
    };
    Ok(Target::new(kind, host, port.unwrap_or(default_port)))
}

/// The `heal` check id for a probe target.
pub fn check_for(t: &Target) -> String {
    if t.label
        .as_deref()
        .is_some_and(|l| l.starts_with("ingress "))
    {
        return "ingress".into();
    }
    match t.kind {
        Kind::Ssh => "ssh".into(),
        Kind::MaybeTls("redis") => "redis".into(),
        Kind::MaybeTls(name) => format!("maybe-tls:{name}"),
        Kind::Tls(StartTls::Postgres) => "postgres".into(),
        Kind::Tls(StartTls::Smtp) => "smtp".into(),
        Kind::Tls(StartTls::Rdp) => "rdp".into(),
        Kind::Tls(StartTls::Mysql) => "mysql".into(),
        Kind::Tls(StartTls::None) => "tls".into(),
    }
}

pub fn probe(t: &Target, timeout: Duration) -> Finding {
    probe_inner(t, timeout).with_check(check_for(t))
}

fn probe_inner(t: &Target, timeout: Duration) -> Finding {
    let label = t.label();
    let sni = t.sni.as_deref();
    match t.kind {
        Kind::Ssh => host::ssh_finding(&label, ssh::probe(&t.host, t.port, timeout)),
        Kind::Tls(mode) => {
            host::tls_finding(&label, tls::probe(&t.host, t.port, sni, mode, timeout))
        }
        Kind::MaybeTls(name) => match tls::probe(&t.host, t.port, sni, StartTls::None, timeout) {
            Ok(p) => host::tls_finding(&label, Ok(p)),
            Err(e) if format!("{e:#}").contains("connecting to") => {
                Finding::new(label, Status::Unknown, format!("{e:#}"))
            }
            Err(_) => Finding::new(
                label,
                Status::NotPq,
                format!("no TLS handshake on this port (plaintext {name}?)"),
            ),
        },
    }
}

/// Probe many targets, a bounded number at a time, keeping input order.
pub fn probe_all(targets: &[Target], timeout: Duration, parallel: usize) -> Vec<Finding> {
    let mut out = Vec::with_capacity(targets.len());
    let n = targets.len();
    for chunk in targets.chunks(parallel.max(1)) {
        crate::progress::step(if n == 1 {
            format!("Probing {}", chunk[0].label())
        } else {
            format!("Probing {} endpoints ({} done)", n, out.len())
        });
        let results: Vec<Finding> = std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|t| s.spawn(move || probe(t, timeout)))
                .collect();
            handles
                .into_iter()
                .zip(chunk)
                .map(|(h, t)| {
                    h.join().unwrap_or_else(|_| {
                        Finding::new(t.label(), Status::Unknown, "probe panicked")
                    })
                })
                .collect()
        });
        out.extend(results);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let t = parse_target("example.com").unwrap();
        assert_eq!(
            (t.kind, t.host.as_str(), t.port),
            (Kind::Tls(StartTls::None), "example.com", 443)
        );
        assert_eq!(parse_target("example.com:22").unwrap().kind, Kind::Ssh);
        assert_eq!(parse_target("ssh://h:2222").unwrap().port, 2222);
        assert_eq!(parse_target("https://h/path").unwrap().port, 443);
        assert_eq!(
            parse_target("postgres://db.internal").unwrap(),
            Target::new(Kind::Tls(StartTls::Postgres), "db.internal", 5432)
        );
        assert_eq!(
            parse_target("mysql://db:3306").unwrap(),
            Target::new(Kind::Tls(StartTls::Mysql), "db", 3306)
        );
        assert_eq!(parse_target("mariadb://db").unwrap().port, 3306);
        assert_eq!(
            parse_target("db.internal:3306").unwrap().kind,
            Kind::Tls(StartTls::Mysql)
        );
        assert_eq!(check_for(&parse_target("mysql://db").unwrap()), "mysql");
        assert_eq!(
            parse_target("mysql://db:3306").unwrap().label(),
            "mysql db:3306"
        );
        assert_eq!(
            parse_target("mx.example.com:587").unwrap().kind,
            Kind::Tls(StartTls::Smtp)
        );
        assert_eq!(
            parse_target("cache:6380").unwrap().kind,
            Kind::MaybeTls("redis")
        );
        assert_eq!(parse_target("sips://pbx").unwrap().port, 5061);
        assert_eq!(parse_target("turns://turn.example.com").unwrap().port, 5349);
        assert_eq!(
            parse_target("rdp://win.example.com").unwrap().kind,
            Kind::Tls(StartTls::Rdp)
        );
        assert_eq!(
            parse_target("win:3389").unwrap().kind,
            Kind::Tls(StartTls::Rdp)
        );
        assert_eq!(
            parse_target("wss://pbx.example.com:8089/ws").unwrap().port,
            8089
        );
        assert_eq!(kind_for_port(5349, ""), Some(Kind::Tls(StartTls::None)));
        assert_eq!(
            parse_target("pbx:5061").unwrap().kind,
            Kind::Tls(StartTls::None)
        );
        assert_eq!(
            parse_target("h:9999").unwrap().kind,
            Kind::Tls(StartTls::None)
        );
        let v6 = parse_target("[::1]:8443").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 8443));
        assert!(parse_target("ftp://x").is_err());
        assert!(parse_target("h:notaport").is_err());
    }

    #[test]
    fn list_files() {
        let t = targets_from_list("# ASR\napi.example.com   # main\n\n  sips://pbx:5061\n#x\n");
        assert_eq!(t, ["api.example.com", "sips://pbx:5061"]);
    }

    #[test]
    fn port_kinds() {
        assert_eq!(kind_for_port(80, "http"), None);
        assert_eq!(kind_for_port(8080, "web"), None);
        assert_eq!(kind_for_port(443, ""), Some(Kind::Tls(StartTls::None)));
        assert_eq!(
            kind_for_port(9000, "https-metrics"),
            Some(Kind::Tls(StartTls::None))
        );
        assert_eq!(
            kind_for_port(15432, "postgresql"),
            Some(Kind::Tls(StartTls::Postgres))
        );
        assert_eq!(kind_for_port(2222, "ssh"), Some(Kind::Ssh));
        assert_eq!(kind_for_port(3306, ""), Some(Kind::Tls(StartTls::Mysql)));
        assert_eq!(
            kind_for_port(13306, "mariadb"),
            Some(Kind::Tls(StartTls::Mysql))
        );
        assert_eq!(kind_for_port(27017, ""), Some(Kind::MaybeTls("mongodb")));
        assert_eq!(
            kind_for_port(3000, "grafana"),
            Some(Kind::MaybeTls("grafana"))
        );
        assert_eq!(kind_for_port(3000, "http"), None);
        assert_eq!(kind_for_port(2377, ""), Some(Kind::Tls(StartTls::None)));
    }
}
