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
    /// A named service that speaks another product's protocol (CockroachDB
    /// and YugabyteDB speak PostgreSQL's): probed like `Tls(mode)`, labelled
    /// and healed as itself.
    Service(&'static str, StartTls),
    /// An IKEv2 responder (IPsec VPN), over UDP: `ike://`.
    Ike,
    /// A QUIC/HTTP/3 endpoint over UDP: `quic://` (default port 443).
    Quic,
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
            Kind::Ike => "ike",
            Kind::Quic => "quic",
            Kind::MaybeTls(name) | Kind::Service(name, _) => name,
            Kind::Tls(StartTls::None) => "tls",
            Kind::Tls(StartTls::Mssql) => "mssql",
            Kind::Tls(StartTls::Nats) => "nats",
            Kind::Tls(StartTls::Postgres) => "postgres",
            Kind::Tls(StartTls::Ldap) => "ldap",
            Kind::Tls(StartTls::Smtp) => "smtp",
            Kind::Tls(StartTls::Rdp) => "rdp",
            Kind::Tls(StartTls::Mysql) => "mysql",
        };
        format!("{name} {}:{}", self.host, self.port)
    }
}

/// Guess what a port speaks from its number (and, from Kubernetes, its name).
/// `None` means plaintext or unknown: not worth a TLS probe by default.
///
/// Only ports that mostly mean one product are mapped by number. Shared
/// ports (8000, 8080, 8200, 8443, 50051, ...) need a scheme or a port name:
/// mapping them here would put the wrong name and fix on other services.
pub fn kind_for_port(port: u16, name: &str) -> Option<Kind> {
    let n = name.to_ascii_lowercase();
    let has = |s: &str| n.contains(s);
    Some(match port {
        22 => Kind::Ssh,
        3389 => Kind::Tls(StartTls::Rdp),
        // 5433 is YugabyteDB's YSQL port, but also a second PostgreSQL
        // cluster on Debian/Ubuntu and Vertica: all PostgreSQL protocol.
        5433 if has("yugabyte") || has("ysql") => Kind::Service("yugabytedb", StartTls::Postgres),
        5432 | 5433 => Kind::Tls(StartTls::Postgres),
        25 | 587 => Kind::Tls(StartTls::Smtp),
        389 => Kind::Tls(StartTls::Ldap),
        636 => Kind::Service("ldaps", StartTls::None),
        3306 => Kind::Tls(StartTls::Mysql),
        1433 => Kind::Tls(StartTls::Mssql),
        4222 => Kind::Tls(StartTls::Nats),
        26257 => Kind::Service("cockroachdb", StartTls::Postgres),
        6379 | 6380 => Kind::MaybeTls("redis"),
        27017..=27019 => Kind::MaybeTls("mongodb"),
        9200 => Kind::MaybeTls("elasticsearch"),
        5601 => Kind::MaybeTls("kibana"),
        7700 => Kind::MaybeTls("meilisearch"),
        4317 | 4318 => Kind::MaybeTls("otlp"),
        2484 => Kind::MaybeTls("oracle"),
        9142 | 19142 => Kind::MaybeTls("cassandra"),
        9440 => Kind::MaybeTls("clickhouse"),
        7687 => Kind::MaybeTls("neo4j"),
        6984 => Kind::MaybeTls("couchdb"),
        9093 => Kind::MaybeTls("kafka"),
        5671 => Kind::MaybeTls("rabbitmq"),
        8883 => Kind::MaybeTls("mqtt"),
        2379 | 2380 => Kind::MaybeTls("etcd"),
        8501 | 8503 => Kind::MaybeTls("consul"),
        11211 => Kind::MaybeTls("memcached"),
        6333 | 6334 => Kind::MaybeTls("qdrant"),
        19530 => Kind::MaybeTls("milvus"),
        8108 => Kind::MaybeTls("typesense"),
        // Always TLS: HTTPS, SMTPS, LDAPS, IMAPS, POP3S, Docker API,
        // Kubernetes API, SIP over TLS, TURN over TLS, SIP/WebRTC over secure
        // WebSockets (7443, Asterisk 8089), kubelet, Swarm managers.
        443 | 465 | 993 | 995 | 2376 | 2377 | 5061 | 5349 | 6443 | 7443 | 8089 | 8443 | 9443
        | 10250 => Kind::Tls(StartTls::None),
        _ if has("ssh") => Kind::Ssh,
        _ if has("cockroach") => Kind::Service("cockroachdb", StartTls::Postgres),
        _ if has("yugabyte") || has("ysql") => Kind::Service("yugabytedb", StartTls::Postgres),
        _ if has("postgres") => Kind::Tls(StartTls::Postgres),
        _ if has("mysql") || has("mariadb") => Kind::Tls(StartTls::Mysql),
        _ if has("mssql") || has("sqlserver") || has("sql-server") => Kind::Tls(StartTls::Mssql),
        _ if has("nats") => Kind::Tls(StartTls::Nats),
        _ if has("ldaps") || has("ldap-tls") => Kind::Service("ldaps", StartTls::None),
        _ if has("ldap") => Kind::Tls(StartTls::Ldap),
        _ if has("redis") || has("valkey") => Kind::MaybeTls("redis"),
        _ if has("mongo") => Kind::MaybeTls("mongodb"),
        _ if has("elastic") || has("opensearch") => Kind::MaybeTls("elasticsearch"),
        _ if has("kibana") => Kind::MaybeTls("kibana"),
        _ if has("grafana") => Kind::MaybeTls("grafana"),
        _ if has("meili") => Kind::MaybeTls("meilisearch"),
        _ if has("otlp") => Kind::MaybeTls("otlp"),
        _ if has("kafka") => Kind::MaybeTls("kafka"),
        _ if has("oracle") || has("tcps") => Kind::MaybeTls("oracle"),
        _ if has("cassandra") || has("scylla") || has("cql") => Kind::MaybeTls("cassandra"),
        _ if has("clickhouse") => Kind::MaybeTls("clickhouse"),
        _ if has("neo4j") || has("bolt") => Kind::MaybeTls("neo4j"),
        _ if has("couchdb") => Kind::MaybeTls("couchdb"),
        _ if has("rabbitmq") || has("amqp") => Kind::MaybeTls("rabbitmq"),
        _ if has("mqtt") => Kind::MaybeTls("mqtt"),
        _ if has("etcd") => Kind::MaybeTls("etcd"),
        _ if has("consul") => Kind::MaybeTls("consul"),
        _ if has("vault") => Kind::MaybeTls("vault"),
        _ if has("memcache") => Kind::MaybeTls("memcached"),
        _ if has("qdrant") => Kind::MaybeTls("qdrant"),
        _ if has("weaviate") => Kind::MaybeTls("weaviate"),
        _ if has("milvus") => Kind::MaybeTls("milvus"),
        _ if has("chroma") => Kind::MaybeTls("chroma"),
        _ if has("typesense") => Kind::MaybeTls("typesense"),
        _ if has("sips") || has("sip-tls") || has("turns") || has("sip-wss") => {
            Kind::Tls(StartTls::None)
        }
        _ if has("https") || has("tls") || has("grpcs") || has("ssl") || has("wss") => {
            Kind::Tls(StartTls::None)
        }
        _ => return None,
    })
}

/// Scheme → (kind, default port).
pub(crate) fn scheme_kind(scheme: &str) -> Option<(Kind, u16)> {
    let maybe = |name, port| Some((Kind::MaybeTls(name), port));
    match scheme {
        "https" | "tls" => Some((Kind::Tls(StartTls::None), 443)),
        "ssh" => Some((Kind::Ssh, 22)),
        "ike" | "ikev2" | "ipsec" => Some((Kind::Ike, crate::ike::PORT)),
        "quic" => Some((Kind::Quic, 443)),
        "postgres" | "postgresql" | "pg" => Some((Kind::Tls(StartTls::Postgres), 5432)),
        "smtp" => Some((Kind::Tls(StartTls::Smtp), 25)),
        "ldap" => Some((Kind::Tls(StartTls::Ldap), 389)),
        "ldaps" => Some((Kind::Service("ldaps", StartTls::None), 636)),
        "sips" => Some((Kind::Tls(StartTls::None), 5061)),
        "wss" => Some((Kind::Tls(StartTls::None), 443)),
        "turns" => Some((Kind::Tls(StartTls::None), 5349)),
        "rdp" => Some((Kind::Tls(StartTls::Rdp), 3389)),
        "mysql" | "mariadb" => Some((Kind::Tls(StartTls::Mysql), 3306)),
        "mssql" | "sqlserver" => Some((Kind::Tls(StartTls::Mssql), 1433)),
        "nats" => Some((Kind::Tls(StartTls::Nats), 4222)),
        "cockroach" | "cockroachdb" => {
            Some((Kind::Service("cockroachdb", StartTls::Postgres), 26257))
        }
        "yugabyte" | "yugabytedb" | "ysql" => {
            Some((Kind::Service("yugabytedb", StartTls::Postgres), 5433))
        }
        "redis" | "rediss" => maybe("redis", 6379),
        "mongodb" => maybe("mongodb", 27017),
        "oracle" | "tcps" => maybe("oracle", 2484),
        "cassandra" | "scylla" | "cql" => maybe("cassandra", 9142),
        "clickhouse" => maybe("clickhouse", 9440),
        "neo4j" | "neo4j+s" | "bolt" | "bolt+s" => maybe("neo4j", 7687),
        "couchdb" => maybe("couchdb", 6984),
        "kafka" => maybe("kafka", 9093),
        "amqps" | "rabbitmq" => maybe("rabbitmq", 5671),
        "mqtts" | "mqtt" => maybe("mqtt", 8883),
        "etcd" => maybe("etcd", 2379),
        "consul" => maybe("consul", 8501),
        "vault" => maybe("vault", 8200),
        "elasticsearch" | "opensearch" => maybe("elasticsearch", 9200),
        "memcached" => maybe("memcached", 11211),
        "qdrant" => maybe("qdrant", 6333),
        "weaviate" => maybe("weaviate", 8080),
        "milvus" => maybe("milvus", 19530),
        "chroma" => maybe("chroma", 8000),
        "meilisearch" => maybe("meilisearch", 7700),
        "typesense" => maybe("typesense", 8108),
        _ => None,
    }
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

/// `host[:port]`, or a URL with one of the schemes in `scheme_kind`
/// (`https://`, `ssh://`, `postgres://`, `mssql://`, `nats://`, ...).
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
        Some(sc) => scheme_kind(sc).ok_or_else(|| anyhow::anyhow!("unknown scheme {sc}://"))?,
        // UDP 500 and 4500 are IKE; not in `kind_for_port`, which maps
        // TCP ports. A bare 4500 gets the NAT-T marker like `ike://`.
        None if matches!(port, Some(crate::ike::PORT | crate::ike::NAT_T_PORT)) => {
            (Kind::Ike, port.unwrap_or(crate::ike::PORT))
        }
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
        .is_some_and(|l| l.starts_with("ingress ") || l.starts_with("gateway "))
    {
        return "ingress".into();
    }
    match t.kind {
        Kind::Ssh => "ssh".into(),
        Kind::Ike => "ike".into(),
        Kind::Quic => "quic".into(),
        Kind::Service(name, _) => name.into(),
        Kind::MaybeTls("redis") => "redis".into(),
        Kind::MaybeTls(name) => format!("maybe-tls:{name}"),
        Kind::Tls(StartTls::Postgres) => "postgres".into(),
        Kind::Tls(StartTls::Smtp) => "smtp".into(),
        Kind::Tls(StartTls::Ldap) => "ldap".into(),
        Kind::Tls(StartTls::Rdp) => "rdp".into(),
        Kind::Tls(StartTls::Mysql) => "mysql".into(),
        Kind::Tls(StartTls::Mssql) => "mssql".into(),
        Kind::Tls(StartTls::Nats) => "nats".into(),
        Kind::Tls(StartTls::None) => "tls".into(),
    }
}

pub fn probe(t: &Target, timeout: Duration) -> Finding {
    let mut f = probe_inner(t, timeout).with_check(check_for(t));
    crate::vpn::appliance_hint(&mut f);
    f
}

fn probe_inner(t: &Target, timeout: Duration) -> Finding {
    let label = t.label();
    let sni = t.sni.as_deref();
    match t.kind {
        Kind::Ssh => host::ssh_finding(&label, ssh::probe(&t.host, t.port, timeout)),
        Kind::Ike => crate::ike::finding(
            &label,
            &crate::net::endpoint(&t.host, t.port),
            crate::ike::probe(&t.host, t.port, timeout),
        ),
        Kind::Quic => host::tls_finding(&label, crate::quic::probe(&t.host, t.port, sni, timeout)),
        Kind::Tls(mode) | Kind::Service(_, mode) => {
            host::tls_finding(&label, tls::probe(&t.host, t.port, sni, mode, timeout))
        }
        // Plaintext Redis answers PING at once: no need to wait out a TLS
        // handshake that will never be answered.
        Kind::MaybeTls("redis") if tls::answers_redis_ping(&t.host, t.port) => Finding::new(
            label,
            crate::report::Status::NotPq,
            "no TLS on this port: plaintext Redis (it answered PING)",
        ),
        Kind::MaybeTls(name) => host::maybe_tls_finding(
            &label,
            name,
            tls::probe(&t.host, t.port, sni, StartTls::None, timeout),
        ),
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
    fn ldap_connection_failures_are_unknown() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let t = parse_target(&format!("ldap://127.0.0.1:{port}")).unwrap();
        let f = probe(&t, Duration::from_millis(300));
        assert_eq!(f.status, Status::Unknown, "{}", f.detail);
        assert_eq!(f.check, "ldap");
    }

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
            parse_target("ldap://dir.example.com").unwrap(),
            Target::new(Kind::Tls(StartTls::Ldap), "dir.example.com", 389)
        );
        assert_eq!(
            parse_target("ldap://dir.example.com").unwrap().label(),
            "ldap dir.example.com:389"
        );
        assert_eq!(
            check_for(&parse_target("ldap://dir.example.com").unwrap()),
            "ldap"
        );
        assert_eq!(
            parse_target("ldaps://dir.example.com").unwrap(),
            Target::new(
                Kind::Service("ldaps", StartTls::None),
                "dir.example.com",
                636
            )
        );
        assert_eq!(
            parse_target("ldaps://dir.example.com").unwrap().label(),
            "ldaps dir.example.com:636"
        );
        assert_eq!(
            check_for(&parse_target("ldaps://dir.example.com").unwrap()),
            "ldaps"
        );
        assert_eq!(
            parse_target("dir:389").unwrap().kind,
            Kind::Tls(StartTls::Ldap)
        );
        assert_eq!(
            parse_target("dir:636").unwrap().kind,
            Kind::Service("ldaps", StartTls::None)
        );
        assert_eq!(kind_for_port(389, ""), Some(Kind::Tls(StartTls::Ldap)));
        assert_eq!(
            kind_for_port(636, ""),
            Some(Kind::Service("ldaps", StartTls::None))
        );
        assert_eq!(kind_for_port(1389, "ldap"), Some(Kind::Tls(StartTls::Ldap)));
        assert_eq!(
            kind_for_port(1636, "ldaps"),
            Some(Kind::Service("ldaps", StartTls::None))
        );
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
        assert_eq!(
            parse_target("ike://vpn.example.com").unwrap(),
            Target::new(Kind::Ike, "vpn.example.com", 500)
        );
        assert_eq!(
            parse_target("quic://cdn.example.com").unwrap(),
            Target::new(Kind::Quic, "cdn.example.com", 443)
        );
        assert_eq!(
            parse_target("quic://cdn.example.com").unwrap().label(),
            "quic cdn.example.com:443"
        );
        assert_eq!(
            check_for(&parse_target("quic://cdn.example.com").unwrap()),
            "quic"
        );
        assert_eq!(parse_target("quic://h:8443").unwrap().port, 8443);
        assert_eq!(parse_target("ipsec://gw:4500").unwrap().port, 4500);
        assert_eq!(parse_target("gw:500").unwrap().kind, Kind::Ike);
        assert_eq!(parse_target("gw:500").unwrap().label(), "ike gw:500");
        assert_eq!(parse_target("gw:4500").unwrap().kind, Kind::Ike);
        assert_eq!(parse_target("gw:4500").unwrap().port, 4500);
        assert_eq!(check_for(&parse_target("ike://gw").unwrap()), "ike");
        assert_eq!(kind_for_port(500, ""), None);
        assert!(parse_target("ftp://x").is_err());
        assert!(parse_target("h:notaport").is_err());
    }

    #[test]
    fn service_targets() {
        let k = |t: &str| parse_target(t).unwrap();
        assert_eq!(
            k("mssql://db"),
            Target::new(Kind::Tls(StartTls::Mssql), "db", 1433)
        );
        assert_eq!(k("sqlserver://db:14330").port, 14330);
        assert_eq!(k("db:1433").kind, Kind::Tls(StartTls::Mssql));
        assert_eq!(k("mssql://db").label(), "mssql db:1433");
        assert_eq!(check_for(&k("mssql://db")), "mssql");
        assert_eq!(
            k("oracle://db"),
            Target::new(Kind::MaybeTls("oracle"), "db", 2484)
        );
        assert_eq!(k("tcps://db").port, 2484);
        assert_eq!(check_for(&k("db:2484")), "maybe-tls:oracle");
        assert_eq!(
            k("cockroach://crdb"),
            Target::new(
                Kind::Service("cockroachdb", StartTls::Postgres),
                "crdb",
                26257
            )
        );
        assert_eq!(k("crdb:26257").label(), "cockroachdb crdb:26257");
        assert_eq!(check_for(&k("crdb:26257")), "cockroachdb");
        assert_eq!(
            k("yugabyte://yb").kind,
            Kind::Service("yugabytedb", StartTls::Postgres)
        );
        assert_eq!(k("yugabyte://yb").port, 5433);
        // 5433 alone is PostgreSQL: a second cluster, Vertica or YugabyteDB.
        assert_eq!(k("db:5433").kind, Kind::Tls(StartTls::Postgres));
        assert_eq!(
            k("nats://mq"),
            Target::new(Kind::Tls(StartTls::Nats), "mq", 4222)
        );
        assert_eq!(k("mq:4222").label(), "nats mq:4222");
        for (t, name, port) in [
            ("cassandra://c", "cassandra", 9142),
            ("scylla://c", "cassandra", 9142),
            ("clickhouse://c", "clickhouse", 9440),
            ("neo4j+s://n", "neo4j", 7687),
            ("bolt://n", "neo4j", 7687),
            ("couchdb://c", "couchdb", 6984),
            ("kafka://k", "kafka", 9093),
            ("amqps://r", "rabbitmq", 5671),
            ("mqtts://m", "mqtt", 8883),
            ("etcd://e", "etcd", 2379),
            ("consul://c", "consul", 8501),
            ("vault://v", "vault", 8200),
            ("opensearch://o", "elasticsearch", 9200),
            ("memcached://m", "memcached", 11211),
            ("qdrant://q", "qdrant", 6333),
            ("weaviate://w", "weaviate", 8080),
            ("milvus://m", "milvus", 19530),
            ("chroma://c", "chroma", 8000),
            ("meilisearch://m", "meilisearch", 7700),
            ("typesense://t", "typesense", 8108),
        ] {
            let target = k(t);
            assert_eq!(
                (target.kind, target.port),
                (Kind::MaybeTls(name), port),
                "{t}"
            );
        }
    }

    #[test]
    fn shared_ports_need_a_name() {
        // Weaviate, Chroma, ClickHouse HTTPS and Vault share ports with
        // other software: only a scheme or a port name says which.
        assert_eq!(kind_for_port(8080, ""), None);
        assert_eq!(kind_for_port(8000, ""), None);
        assert_eq!(kind_for_port(8200, ""), None);
        assert_eq!(kind_for_port(50051, ""), None);
        assert_eq!(kind_for_port(8443, ""), Some(Kind::Tls(StartTls::None)));
        assert_eq!(
            kind_for_port(8080, "weaviate-http"),
            Some(Kind::MaybeTls("weaviate"))
        );
        assert_eq!(
            kind_for_port(50051, "grpc-weaviate"),
            Some(Kind::MaybeTls("weaviate"))
        );
        assert_eq!(
            kind_for_port(8000, "chroma"),
            Some(Kind::MaybeTls("chroma"))
        );
        assert_eq!(
            kind_for_port(8443, "clickhouse-https"),
            Some(Kind::Tls(StartTls::None))
        );
        assert_eq!(kind_for_port(8200, "vault"), Some(Kind::MaybeTls("vault")));
        assert_eq!(
            kind_for_port(1434, "mssql"),
            Some(Kind::Tls(StartTls::Mssql))
        );
        assert_eq!(
            kind_for_port(5433, "ysql"),
            Some(Kind::Service("yugabytedb", StartTls::Postgres))
        );
        assert_eq!(kind_for_port(4222, ""), Some(Kind::Tls(StartTls::Nats)));
        assert_eq!(kind_for_port(9093, ""), Some(Kind::MaybeTls("kafka")));
        assert_eq!(kind_for_port(2379, ""), Some(Kind::MaybeTls("etcd")));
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
