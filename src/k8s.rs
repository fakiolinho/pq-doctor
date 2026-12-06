//! Kubernetes discovery: list Services and Ingresses through the API server
//! (in-cluster service-account credentials) and turn their ports and TLS
//! hosts into probe targets.
//!
//! Unlike the probes, the API connection is fully verified against the
//! cluster CA: it carries a bearer token.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde_json::Value;

use crate::target::{kind_for_port, Kind, Target};
use crate::tls::StartTls;

pub const SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

pub struct Filter {
    pub namespaces: Vec<String>,
    pub exclude_namespaces: Vec<String>,
    pub all_ports: bool,
}

impl Filter {
    fn allows(&self, ns: &str) -> bool {
        (self.namespaces.is_empty() || self.namespaces.iter().any(|n| n == ns))
            && !self.exclude_namespaces.iter().any(|n| n == ns)
    }
}

#[derive(Default, Debug)]
pub struct Discovery {
    pub targets: Vec<Target>,
    /// Ports that look plaintext or unknown, as `ns/svc:port`.
    pub skipped: Vec<String>,
}

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn items(list: &Value) -> &[Value] {
    list.get("items")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Targets from a ServiceList.
pub fn services(list: &Value, f: &Filter, d: &mut Discovery) {
    for svc in items(list) {
        let ns = s(svc, &["metadata", "namespace"]);
        let name = s(svc, &["metadata", "name"]);
        if name.is_empty() || !f.allows(ns) {
            continue;
        }
        let host = if s(svc, &["spec", "type"]) == "ExternalName" {
            s(svc, &["spec", "externalName"]).to_string()
        } else {
            // Resolves through the pod's DNS search path whatever the cluster domain.
            format!("{name}.{ns}.svc")
        };
        if host.is_empty() {
            continue;
        }
        let ports = svc
            .pointer("/spec/ports")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for p in ports {
            let proto = s(p, &["protocol"]);
            if !(proto.is_empty() || proto == "TCP") {
                continue;
            }
            let Some(port) = p
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
            else {
                continue;
            };
            let hint = format!("{} {}", s(p, &["name"]), s(p, &["appProtocol"]));
            let kind =
                kind_for_port(port, &hint).or(f.all_ports.then_some(Kind::Tls(StartTls::None)));
            match kind {
                Some(kind) => {
                    let mut t = Target::new(kind, host.clone(), port);
                    t.label = Some(format!("svc {ns}/{name}:{port}"));
                    d.targets.push(t);
                }
                None => d.skipped.push(format!("{ns}/{name}:{port}")),
            }
        }
    }
}

/// Targets from an IngressList: every host listed under `spec.tls`.
pub fn ingresses(list: &Value, f: &Filter, d: &mut Discovery) {
    let mut seen = std::collections::BTreeSet::new();
    for ing in items(list) {
        let ns = s(ing, &["metadata", "namespace"]);
        let name = s(ing, &["metadata", "name"]);
        if !f.allows(ns) {
            continue;
        }
        let tls = ing
            .pointer("/spec/tls")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for entry in tls {
            let hosts = entry
                .get("hosts")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for h in hosts.iter().filter_map(Value::as_str) {
                if h.starts_with('*') {
                    d.skipped.push(format!("{ns}/{name} {h} (wildcard)"));
                    continue;
                }
                if !seen.insert(h.to_string()) {
                    continue;
                }
                let mut t = Target::new(Kind::Tls(StartTls::None), h, 443);
                t.label = Some(format!("ingress {ns}/{name} {h}"));
                t.sni = Some(h.to_string());
                d.targets.push(t);
            }
        }
    }
}

/// A minimal, read-only Kubernetes API client using the pod's service account.
pub struct InCluster {
    host: String,
    port: u16,
    token: String,
    config: Arc<ClientConfig>,
    timeout: Duration,
}

impl InCluster {
    pub fn from_env(timeout: Duration) -> Result<Self> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
            anyhow!(
                "not running inside a Kubernetes pod (KUBERNETES_SERVICE_HOST unset); \
                 use --services-json / --ingresses-json with kubectl output instead"
            )
        })?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(443);
        let dir = Path::new(SA_DIR);
        let token = std::fs::read_to_string(dir.join("token"))
            .context("reading service-account token")?
            .trim()
            .to_string();
        let mut roots = RootCertStore::empty();
        for cert in
            CertificateDer::pem_file_iter(dir.join("ca.crt")).context("reading cluster CA")?
        {
            roots.add(cert.context("parsing cluster CA")?)?;
        }
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(InCluster {
            host,
            port,
            token,
            config: Arc::new(config),
            timeout,
        })
    }

    fn get(&self, path: &str) -> Result<Value> {
        let mut sock = crate::tls::connect(&self.host, self.port, self.timeout)?;
        // The API server's certificate always covers this name.
        let name = ServerName::try_from("kubernetes.default.svc").unwrap();
        let mut conn = ClientConnection::new(self.config.clone(), name)?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        // HTTP/1.0 so the response is not chunked; it ends when the server closes.
        write!(
            stream,
            "GET {path} HTTP/1.0\r\nHost: kubernetes.default.svc\r\n\
             Authorization: Bearer {}\r\nAccept: application/json\r\n\r\n",
            self.token
        )?;
        let mut buf = Vec::new();
        match stream.read_to_end(&mut buf) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e.into()),
        }
        parse_http(&buf).with_context(|| format!("GET {path}"))
    }

    /// GET a list, following `continue` tokens.
    pub fn list(&self, path: &str) -> Result<Value> {
        let mut all = Vec::new();
        let mut cont = String::new();
        loop {
            let mut p = format!("{path}?limit=500");
            if !cont.is_empty() {
                p.push_str("&continue=");
                p.push_str(&urlencode(&cont));
            }
            let page = self.get(&p)?;
            all.extend(items(&page).iter().cloned());
            cont = s(&page, &["metadata", "continue"]).to_string();
            if cont.is_empty() {
                break;
            }
        }
        Ok(serde_json::json!({ "items": all }))
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Status check and JSON body of a raw HTTP/1.x response.
pub fn parse_http(raw: &[u8]) -> Result<Value> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("no HTTP header terminator")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = &raw[split + 4..];
    let code: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .context("bad HTTP status line")?;
    if code != 200 {
        let msg = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(String::from))
            .unwrap_or_else(|| String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned());
        bail!("HTTP {code}: {msg}");
    }
    Ok(serde_json::from_slice(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn all() -> Filter {
        Filter {
            namespaces: vec![],
            exclude_namespaces: vec![],
            all_ports: false,
        }
    }

    fn svc_list() -> Value {
        json!({"items": [
            {"metadata": {"name": "kubernetes", "namespace": "default"},
             "spec": {"type": "ClusterIP", "ports": [{"name": "https", "port": 443, "protocol": "TCP"}]}},
            {"metadata": {"name": "db", "namespace": "shop"},
             "spec": {"ports": [{"name": "postgresql", "port": 5432}]}},
            {"metadata": {"name": "web", "namespace": "shop"},
             "spec": {"ports": [{"name": "http", "port": 80}, {"name": "tls", "port": 8443}]}},
            {"metadata": {"name": "dns", "namespace": "kube-system"},
             "spec": {"ports": [{"name": "dns", "port": 53, "protocol": "UDP"},
                                {"name": "metrics", "port": 9153, "protocol": "TCP"}]}},
            {"metadata": {"name": "payments", "namespace": "shop"},
             "spec": {"type": "ExternalName", "externalName": "api.example.com",
                      "ports": [{"port": 443}]}}
        ]})
    }

    #[test]
    fn services_become_targets() {
        let mut d = Discovery::default();
        services(&svc_list(), &all(), &mut d);
        let got: Vec<(String, u16, Kind)> = d
            .targets
            .iter()
            .map(|t| (t.host.clone(), t.port, t.kind))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "kubernetes.default.svc".into(),
                    443,
                    Kind::Tls(StartTls::None)
                ),
                ("db.shop.svc".into(), 5432, Kind::Tls(StartTls::Postgres)),
                ("web.shop.svc".into(), 8443, Kind::Tls(StartTls::None)),
                ("api.example.com".into(), 443, Kind::Tls(StartTls::None)),
            ]
        );
        assert_eq!(d.targets[1].label(), "svc shop/db:5432");
        assert_eq!(d.skipped, ["shop/web:80", "kube-system/dns:9153"]);
    }

    #[test]
    fn namespace_filters_and_all_ports() {
        let mut d = Discovery::default();
        let f = Filter {
            namespaces: vec!["shop".into()],
            exclude_namespaces: vec![],
            all_ports: true,
        };
        services(&svc_list(), &f, &mut d);
        assert_eq!(d.targets.len(), 4); // db, web:80, web:8443, payments
        assert!(d.skipped.is_empty());

        let mut d = Discovery::default();
        let f = Filter {
            namespaces: vec![],
            exclude_namespaces: vec!["kube-system".into(), "default".into()],
            all_ports: false,
        };
        services(&svc_list(), &f, &mut d);
        assert!(d.targets.iter().all(|t| !t.host.contains("default")));
    }

    #[test]
    fn ingress_tls_hosts() {
        let list = json!({"items": [
            {"metadata": {"name": "shop", "namespace": "shop"},
             "spec": {"tls": [{"hosts": ["shop.example.com", "*.example.com"]}]}},
            {"metadata": {"name": "shop2", "namespace": "shop"},
             "spec": {"tls": [{"hosts": ["shop.example.com"]}], "rules": []}},
            {"metadata": {"name": "plain", "namespace": "shop"}, "spec": {}}
        ]});
        let mut d = Discovery::default();
        ingresses(&list, &all(), &mut d);
        assert_eq!(d.targets.len(), 1);
        assert_eq!(d.targets[0].sni.as_deref(), Some("shop.example.com"));
        assert_eq!(d.skipped.len(), 1);
    }

    #[test]
    fn http_parsing() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"items\":[]}";
        assert_eq!(parse_http(ok).unwrap(), json!({"items": []}));
        let denied = b"HTTP/1.1 403 Forbidden\r\n\r\n{\"message\":\"services is forbidden\"}";
        let e = parse_http(denied).unwrap_err().to_string();
        assert!(e.contains("403") && e.contains("forbidden"), "{e}");
        assert!(parse_http(b"garbage").is_err());
    }

    #[test]
    fn continue_token_encoding() {
        assert_eq!(urlencode("eyJ2Ijoi=+/"), "eyJ2Ijoi%3D%2B%2F");
    }
}
