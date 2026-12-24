//! `pq-doctor nomad`: services registered in Nomad's own service catalog,
//! probed at each registration's address and port.
//!
//! Read-only: `GET /v1/services` (every namespace the token can see) and
//! `GET /v1/service/<name>` per service, with the same environment as the
//! nomad CLI (`NOMAD_ADDR`, `NOMAD_TOKEN`, `NOMAD_CACERT`,
//! `NOMAD_CLIENT_CERT`/`NOMAD_CLIENT_KEY`, `NOMAD_TLS_SERVER_NAME`,
//! `NOMAD_NAMESPACE`, `NOMAD_REGION`). The API connection goes through the
//! network gate like a named target. Certificates are always verified:
//! `NOMAD_SKIP_VERIFY` is not honoured. Or: files of
//! `nomad service info -json <name>` output, and no API at all.
//!
//! Services Nomad registers in Consul (`provider = "consul"`) are in
//! Consul's catalog, not here.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde_json::Value;

use crate::target::{kind_for_port, Kind, Target};
use crate::tls::StartTls;

pub const DEFAULT_ADDR: &str = "http://127.0.0.1:4646";

#[derive(Debug, Default)]
pub struct Discovery {
    pub targets: Vec<Target>,
    /// Registrations that look plaintext or unknown, as `ns/name addr:port`.
    pub skipped: Vec<String>,
    /// The datacenters the registrations are in.
    pub datacenters: std::collections::BTreeSet<String>,
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Targets from service registrations: the API's `/v1/service/<name>`
/// or `nomad service info -json <name>` (a JSON array of registrations).
pub fn registrations(regs: &Value, all_ports: bool, d: &mut Discovery) -> Result<()> {
    let Some(list) = regs.as_array() else {
        bail!("expected a JSON array of service registrations (`nomad service info -json <name>`)");
    };
    for r in list {
        if r.get("Services").is_some() {
            bail!("this is `nomad service list -json` output, which has no addresses: give `nomad service info -json <name>` for each service");
        }
        let name = s(r, "ServiceName");
        let ns = s(r, "Namespace");
        let addr = s(r, "Address");
        let Some(port) = r
            .get("Port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n > 0)
        else {
            continue;
        };
        if name.is_empty() || addr.is_empty() {
            continue;
        }
        let dc = s(r, "Datacenter");
        if !dc.is_empty() {
            d.datacenters.insert(dc.to_string());
        }
        if d.targets.iter().any(|t| t.host == addr && t.port == port) {
            continue;
        }
        let tags: Vec<&str> = r
            .get("Tags")
            .and_then(Value::as_array)
            .map(|t| t.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let hint = format!("{name} {}", tags.join(" "));
        let ns_name = if ns.is_empty() || ns == "default" {
            name.to_string()
        } else {
            format!("{ns}/{name}")
        };
        match kind_for_port(port, &hint).or(all_ports.then_some(Kind::Tls(StartTls::None))) {
            Some(kind) => {
                let mut t = Target::new(kind, addr, port);
                t.label = Some(format!(
                    "nomad service {ns_name} {}",
                    crate::identity::endpoint(addr, port)
                ));
                d.targets.push(t);
            }
            None => d.skipped.push(format!(
                "{ns_name} {}",
                crate::identity::endpoint(addr, port)
            )),
        }
    }
    Ok(())
}

/// `(namespace, service name)` pairs from `GET /v1/services`.
pub fn service_names(list: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for ns in list.as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let n = s(ns, "Namespace");
        for svc in ns
            .get("Services")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let name = s(svc, "ServiceName");
            if !name.is_empty() {
                out.push((n.to_string(), name.to_string()));
            }
        }
    }
    out
}

/// `NOMAD_ADDR`, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub https: bool,
    pub host: String,
    pub port: u16,
}

impl Addr {
    pub fn parse(url: &str) -> Result<Addr> {
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else if url.starts_with("unix://") {
            bail!("NOMAD_ADDR={url}: a unix socket isn't supported; use the HTTP(S) address");
        } else {
            // The nomad CLI takes a bare host:port as http.
            (false, url)
        };
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (h, after) = v6
                    .split_once(']')
                    .with_context(|| format!("NOMAD_ADDR={url}: bad IPv6 address"))?;
                (h, after.strip_prefix(':'))
            }
            None => match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            },
        };
        if host.is_empty() {
            bail!("NOMAD_ADDR={url}: no host");
        }
        let port = match port {
            Some(p) => p
                .parse()
                .with_context(|| format!("NOMAD_ADDR={url}: bad port"))?,
            None => 4646,
        };
        Ok(Addr {
            https,
            host: host.to_string(),
            port,
        })
    }

    pub fn endpoint(&self) -> String {
        crate::identity::endpoint(&self.host, self.port)
    }
}

/// The address from the environment, as the nomad CLI reads it.
pub fn addr_from_env() -> Result<Addr> {
    Addr::parse(
        &std::env::var("NOMAD_ADDR")
            .ok()
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| DEFAULT_ADDR.to_string()),
    )
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

/// A minimal read-only Nomad API client.
pub struct Api {
    pub addr: Addr,
    token: Option<String>,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    region: Option<String>,
    timeout: Duration,
}

impl Api {
    pub fn from_env(addr: Addr, timeout: Duration) -> Result<Api> {
        let tls = if addr.https {
            let mut roots =
                RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(ca) = env("NOMAD_CACERT") {
                for c in CertificateDer::pem_file_iter(&ca)
                    .with_context(|| format!("reading NOMAD_CACERT {ca}"))?
                {
                    roots.add(c.with_context(|| format!("parsing NOMAD_CACERT {ca}"))?)?;
                }
            }
            let builder = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots);
            let cfg = match (env("NOMAD_CLIENT_CERT"), env("NOMAD_CLIENT_KEY")) {
                (Some(cert), Some(key)) => {
                    let certs = CertificateDer::pem_file_iter(&cert)
                        .with_context(|| format!("reading NOMAD_CLIENT_CERT {cert}"))?
                        .collect::<Result<Vec<_>, _>>()
                        .with_context(|| format!("parsing NOMAD_CLIENT_CERT {cert}"))?;
                    let key = PrivateKeyDer::from_pem_file(&key)
                        .with_context(|| format!("reading NOMAD_CLIENT_KEY {key}"))?;
                    builder.with_client_auth_cert(certs, key)?
                }
                _ => builder.with_no_client_auth(),
            };
            let name = env("NOMAD_TLS_SERVER_NAME").unwrap_or_else(|| addr.host.clone());
            let name = ServerName::try_from(name.clone())
                .with_context(|| format!("{name} is not a valid TLS server name"))?;
            Some((Arc::new(cfg), name))
        } else {
            None
        };
        if env("NOMAD_SKIP_VERIFY").is_some() {
            crate::progress::note(
                "pq-doctor: NOMAD_SKIP_VERIFY is ignored: the Nomad API's certificate is always verified (set NOMAD_CACERT for a private CA)",
            );
        }
        Ok(Api {
            addr,
            token: env("NOMAD_TOKEN"),
            tls,
            region: env("NOMAD_REGION"),
            timeout,
        })
    }

    /// GET `path` (with `?`-query already in it, or not).
    pub fn get(&self, path: &str) -> Result<Value> {
        let mut path = path.to_string();
        if let Some(r) = &self.region {
            path.push(if path.contains('?') { '&' } else { '?' });
            path.push_str(&format!("region={}", urlencode(r)));
        }
        let mut sock = crate::tls::connect(&self.addr.host, self.addr.port, self.timeout)?;
        let mut req = format!(
            "GET {path} HTTP/1.0\r\nHost: {}\r\nAccept: application/json\r\n",
            self.addr.endpoint()
        );
        if let Some(t) = &self.token {
            req.push_str(&format!("X-Nomad-Token: {t}\r\n"));
        }
        req.push_str("\r\n");
        let mut buf = Vec::new();
        let read = match &self.tls {
            Some((cfg, name)) => {
                let mut conn = ClientConnection::new(cfg.clone(), name.clone())?;
                let mut stream = rustls::Stream::new(&mut conn, &mut sock);
                stream.write_all(req.as_bytes())?;
                stream.take(64 << 20).read_to_end(&mut buf)
            }
            None => {
                sock.write_all(req.as_bytes())?;
                sock.take(64 << 20).read_to_end(&mut buf)
            }
        };
        match read {
            Ok(n) if n == 64 << 20 => {
                anyhow::bail!("GET {path}: response over the 64 MiB limit")
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e.into()),
        }
        crate::k8s::parse_http(&buf).with_context(|| format!("GET {path}"))
    }
}

pub fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b'*' => "*".to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// List every service in `namespace` (`*`: all the token can see) and each
/// one's registrations, through `get`.
pub fn discover(
    get: &dyn Fn(&str) -> Result<Value>,
    namespace: &str,
    all_ports: bool,
    d: &mut Discovery,
) -> Result<usize> {
    let list = get(&format!("/v1/services?namespace={}", urlencode(namespace)))?;
    let names = service_names(&list);
    if names.len() > 10_000 {
        anyhow::bail!("too many services returned (over 10000)");
    }
    for (ns, name) in &names {
        let regs = get(&format!(
            "/v1/service/{}?namespace={}",
            urlencode(name),
            urlencode(ns)
        ))?;
        registrations(&regs, all_ports, d)?;
    }
    Ok(names.len())
}

/// The report's default asset: `NOMAD_REGION`, else the API address; from
/// files, the one datacenter they are all in.
pub fn asset(region: Option<&str>, api: Option<&Addr>, d: &Discovery) -> Option<String> {
    if let Some(r) = region.filter(|r| !r.is_empty()) {
        return Some(r.to_string());
    }
    if let Some(a) = api {
        return Some(a.endpoint());
    }
    (d.datacenters.len() == 1).then(|| d.datacenters.iter().next().cloned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `/v1/service/web` and `/v1/service/db` (the API's documented shape).
    fn regs() -> Value {
        json!([
            {"Address": "10.0.1.5", "AllocID": "177160af", "CreateIndex": 14, "Datacenter": "dc1",
             "ID": "_nomad-task-177160af-web-https", "JobID": "web", "ModifyIndex": 24,
             "Namespace": "default", "NodeID": "7406e90b", "Port": 27601, "ServiceName": "web",
             "Tags": ["https", "traefik.enable=true"]},
            {"Address": "10.0.1.6", "Datacenter": "dc1", "Namespace": "shop", "Port": 5432,
             "ServiceName": "db", "Tags": []},
            {"Address": "10.0.1.7", "Datacenter": "dc1", "Namespace": "default", "Port": 8080,
             "ServiceName": "api", "Tags": ["http"]},
            {"Address": "10.0.1.6", "Datacenter": "dc1", "Namespace": "shop", "Port": 5432,
             "ServiceName": "db", "Tags": []}
        ])
    }

    #[test]
    fn registrations_become_targets() {
        let mut d = Discovery::default();
        registrations(&regs(), false, &mut d).unwrap();
        let got: Vec<(String, u16, Kind, String)> = d
            .targets
            .iter()
            .map(|t| (t.host.clone(), t.port, t.kind, t.label()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "10.0.1.5".into(),
                    27601,
                    Kind::Tls(StartTls::None),
                    "nomad service web 10.0.1.5:27601".into()
                ),
                (
                    "10.0.1.6".into(),
                    5432,
                    Kind::Tls(StartTls::Postgres),
                    "nomad service shop/db 10.0.1.6:5432".into()
                ),
            ]
        );
        assert_eq!(d.skipped, ["api 10.0.1.7:8080"]);
        assert_eq!(d.datacenters.len(), 1);
        assert_eq!(asset(None, None, &d).as_deref(), Some("dc1"));

        let mut d = Discovery::default();
        registrations(&regs(), true, &mut d).unwrap();
        assert_eq!(d.targets.len(), 3);
    }

    #[test]
    fn list_output_is_refused_with_a_hint() {
        let list =
            json!([{"Namespace": "default", "Services": [{"ServiceName": "web", "Tags": []}]}]);
        let e = registrations(&list, false, &mut Discovery::default()).unwrap_err();
        assert!(e.to_string().contains("nomad service info -json"), "{e}");
        assert!(registrations(&json!({}), false, &mut Discovery::default()).is_err());
        assert_eq!(service_names(&list), [("default".into(), "web".into())]);
    }

    #[test]
    fn discovery_through_the_api() {
        let get = |p: &str| -> Result<Value> {
            Ok(match p {
                "/v1/services?namespace=*" => json!([
                    {"Namespace": "default", "Services": [{"ServiceName": "web", "Tags": ["https"]}]},
                    {"Namespace": "shop", "Services": [{"ServiceName": "db", "Tags": []}]}
                ]),
                "/v1/service/web?namespace=default" => json!([regs()[0].clone()]),
                "/v1/service/db?namespace=shop" => json!([regs()[1].clone()]),
                other => panic!("unexpected GET {other}"),
            })
        };
        let mut d = Discovery::default();
        assert_eq!(discover(&get, "*", false, &mut d).unwrap(), 2);
        assert_eq!(d.targets.len(), 2);
        // An API error (an ACL token without read-job, say) stops the run.
        let denied = |_: &str| -> Result<Value> {
            crate::k8s::parse_http(b"HTTP/1.1 403 Forbidden\r\n\r\nPermission denied")
        };
        let e = discover(&denied, "*", false, &mut Discovery::default()).unwrap_err();
        assert!(format!("{e:#}").contains("403"));
    }

    #[test]
    fn addresses() {
        assert_eq!(
            Addr::parse(DEFAULT_ADDR).unwrap(),
            Addr {
                https: false,
                host: "127.0.0.1".into(),
                port: 4646
            }
        );
        let a = Addr::parse("https://nomad.service.consul:4646/").unwrap();
        assert!(a.https && a.host == "nomad.service.consul" && a.port == 4646);
        assert_eq!(Addr::parse("https://nomad.internal").unwrap().port, 4646);
        assert_eq!(
            Addr::parse("http://[fd00::1]:4646").unwrap().endpoint(),
            "[fd00::1]:4646"
        );
        assert!(Addr::parse("unix:///var/run/nomad.sock").is_err());
        assert!(Addr::parse("http://:4646").is_err());
        assert_eq!(
            asset(Some("eu-west"), None, &Discovery::default()).as_deref(),
            Some("eu-west")
        );
        let a = Addr::parse("10.0.0.2:4646").unwrap();
        assert_eq!(
            asset(None, Some(&a), &Discovery::default()).as_deref(),
            Some("10.0.0.2:4646")
        );
        assert_eq!(urlencode("my svc"), "my%20svc");
    }
}
