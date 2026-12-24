//! Kubernetes discovery: list Services, Ingresses, Gateway API listeners and
//! (on OpenShift) Routes through the API server (in-cluster service-account
//! credentials) and turn their ports and TLS hosts into probe targets.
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

/// Targets from an OpenShift RouteList (`route.openshift.io/v1`): each
/// Route with TLS (edge, passthrough or re-encrypt) is `https://<host>`,
/// probed on 443 with its host as SNI. Routes without TLS are plaintext
/// and skipped; a host already found (an Ingress) isn't probed twice.
pub fn routes(list: &Value, f: &Filter, d: &mut Discovery) {
    for r in items(list) {
        let ns = s(r, &["metadata", "namespace"]);
        let name = s(r, &["metadata", "name"]);
        if !f.allows(ns) {
            continue;
        }
        let host = s(r, &["spec", "host"]);
        if host.is_empty() {
            continue;
        }
        if r.pointer("/spec/tls").is_none_or(Value::is_null) {
            d.skipped
                .push(format!("{ns}/{name} {host} (route without TLS)"));
            continue;
        }
        if host.starts_with('*') {
            d.skipped.push(format!("{ns}/{name} {host} (wildcard)"));
            continue;
        }
        if d.targets.iter().any(|t| t.host == host && t.port == 443) {
            continue;
        }
        let termination = s(r, &["spec", "tls", "termination"]);
        let mut t = Target::new(Kind::Tls(StartTls::None), host, 443);
        t.label = Some(if termination.is_empty() {
            format!("route {ns}/{name} {host}")
        } else {
            format!("route {ns}/{name} {host} ({termination})")
        });
        t.sni = Some(host.to_string());
        d.targets.push(t);
    }
}

fn gateway_addresses(gw: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for path in ["/status/addresses", "/spec/addresses"] {
        if let Some(arr) = gw.pointer(path).and_then(Value::as_array) {
            for a in arr {
                if let Some(v) = a.get("value").and_then(Value::as_str) {
                    if !v.is_empty() && !out.iter().any(|x| x == v) {
                        out.push(v.to_string());
                    }
                }
            }
        }
    }
    out
}

fn gateway_route_matches(
    route: &Value,
    gw_ns: &str,
    gw_name: &str,
    listener: &str,
    port: u16,
) -> bool {
    let route_ns = s(route, &["metadata", "namespace"]);
    let refs = route
        .pointer("/spec/parentRefs")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for pr in refs {
        let kind = pr.get("kind").and_then(Value::as_str).unwrap_or("Gateway");
        if !kind.eq_ignore_ascii_case("Gateway") {
            continue;
        }
        if pr.get("name").and_then(Value::as_str).unwrap_or("") != gw_name {
            continue;
        }
        let pns = pr
            .get("namespace")
            .and_then(Value::as_str)
            .filter(|x| !x.is_empty())
            .unwrap_or(route_ns);
        if pns != gw_ns {
            continue;
        }
        if let Some(group) = pr.get("group").and_then(Value::as_str) {
            if !group.is_empty() && group != "gateway.networking.k8s.io" {
                continue;
            }
        }
        if let Some(sec) = pr.get("sectionName").and_then(Value::as_str) {
            if !sec.is_empty() && sec != listener {
                continue;
            }
        }
        if let Some(p) = pr.get("port").and_then(Value::as_u64) {
            if p != u64::from(port) {
                continue;
            }
        }
        return true;
    }
    false
}

fn gateway_route_hosts(
    routes: &Value,
    gw_ns: &str,
    gw_name: &str,
    listener: &str,
    port: u16,
    f: &Filter,
) -> Vec<String> {
    let mut hosts = Vec::new();
    for r in items(routes) {
        let kind = s(r, &["kind"]);
        if !kind.is_empty() && !matches!(kind, "HTTPRoute" | "GRPCRoute" | "TLSRoute") {
            continue;
        }
        let ns = s(r, &["metadata", "namespace"]);
        if !f.allows(ns) || !gateway_route_matches(r, gw_ns, gw_name, listener, port) {
            continue;
        }
        let hs = r
            .pointer("/spec/hostnames")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for h in hs.iter().filter_map(Value::as_str) {
            if !h.is_empty() && !hosts.iter().any(|x| x == h) {
                hosts.push(h.to_string());
            }
        }
    }
    hosts
}

fn gateway_sni(host: &str) -> Option<String> {
    let trimmed = host.trim_matches(['[', ']']);
    trimmed
        .parse::<std::net::IpAddr>()
        .is_err()
        .then(|| host.to_string())
}

fn add_gateway_target(
    d: &mut Discovery,
    seen: &mut std::collections::BTreeSet<(String, u16)>,
    ns: &str,
    name: &str,
    host: &str,
    port: u16,
    sni: Option<String>,
) -> bool {
    if host.is_empty() || host.starts_with('*') || !seen.insert((host.to_string(), port)) {
        return false;
    }
    let mut t = Target::new(Kind::Tls(StartTls::None), host, port);
    t.label = Some(format!(
        "gateway {ns}/{name} {}",
        crate::identity::endpoint(host, port)
    ));
    t.sni = sni;
    d.targets.push(t);
    true
}

/// Targets from Gateway API Gateways and attached HTTPRoute/GRPCRoute/TLSRoute
/// resources (`gateway.networking.k8s.io/v1`). Each TLS-capable listener
/// probes its hostname, its attached route hostnames, and falls back to the
/// Gateway's addresses when neither gives a host. Plaintext HTTP/TCP/UDP
/// listeners and wildcard-only hosts without an address are skipped.
pub fn gateways(gateways: &Value, routes: &Value, f: &Filter, d: &mut Discovery) {
    let mut seen: std::collections::BTreeSet<(String, u16)> =
        d.targets.iter().map(|t| (t.host.clone(), t.port)).collect();
    for gw in items(gateways) {
        let ns = s(gw, &["metadata", "namespace"]);
        let name = s(gw, &["metadata", "name"]);
        if name.is_empty() || !f.allows(ns) {
            continue;
        }
        let addresses = gateway_addresses(gw);
        let listeners = gw
            .pointer("/spec/listeners")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for l in listeners {
            let lname = s(l, &["name"]);
            let label_name = if lname.is_empty() { "?" } else { lname };
            let Some(port) = l
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|p| *p > 0)
            else {
                d.skipped
                    .push(format!("{ns}/{name} listener {label_name} (no port)"));
                continue;
            };
            let proto = s(l, &["protocol"]).to_ascii_uppercase();
            if !matches!(proto.as_str(), "HTTPS" | "TLS" | "GRPC") {
                let why = if proto.is_empty() {
                    "no protocol"
                } else {
                    &proto
                };
                d.skipped
                    .push(format!("{ns}/{name} listener {label_name}:{port} ({why})"));
                continue;
            }
            let listener_host = s(l, &["hostname"]);
            let mut hosts: Vec<String> = Vec::new();
            if !listener_host.is_empty() && !listener_host.starts_with('*') {
                hosts.push(listener_host.to_string());
            }
            let route_hosts = gateway_route_hosts(routes, ns, name, lname, port, f);
            let mut wildcards: Vec<String> = Vec::new();
            for h in route_hosts {
                if h.starts_with('*') {
                    wildcards.push(h);
                } else if !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
            let had_hosts = !hosts.is_empty();
            let mut added = false;
            for h in &hosts {
                if add_gateway_target(d, &mut seen, ns, name, h, port, Some(h.clone())) {
                    added = true;
                }
            }
            if !had_hosts {
                for addr in &addresses {
                    if add_gateway_target(d, &mut seen, ns, name, addr, port, gateway_sni(addr)) {
                        added = true;
                    }
                }
            }
            for w in &wildcards {
                d.skipped
                    .push(format!("{ns}/{name} listener {label_name} {w} (wildcard)"));
            }
            if !had_hosts && !added {
                if listener_host.starts_with('*') {
                    d.skipped.push(format!(
                        "{ns}/{name} listener {label_name} {listener_host} (wildcard)"
                    ));
                } else if wildcards.is_empty() {
                    d.skipped.push(format!(
                        "{ns}/{name} listener {label_name}:{port} (no hostname or address)"
                    ));
                }
            }
        }
    }
}

const GATEWAY_API: &str = "/apis/gateway.networking.k8s.io/v1";

fn list_gateways_api(
    get: &dyn Fn(&str) -> Result<Value>,
    ns_enc: Option<&str>,
    f: &Filter,
    d: &mut Discovery,
    notes: &mut Vec<String>,
) {
    if let Err(e) = get(GATEWAY_API) {
        if not_found(&e) {
            return;
        }
    }
    let base = match ns_enc {
        Some(enc) => format!("{GATEWAY_API}/namespaces/{enc}"),
        None => GATEWAY_API.to_string(),
    };
    let gw = match list_with(get, &format!("{base}/gateways")) {
        Ok(list) => list,
        Err(e) if not_found(&e) => return,
        Err(e) => {
            notes.push(format!("pq-doctor: skipping Gateway API: {}", short(&e)));
            return;
        }
    };
    let mut route_items = Vec::new();
    for (kind, resource) in [
        ("HTTPRoute", "httproutes"),
        ("GRPCRoute", "grpcroutes"),
        ("TLSRoute", "tlsroutes"),
    ] {
        match list_with(get, &format!("{base}/{resource}")) {
            Ok(list) => route_items.extend(items(&list).iter().cloned()),
            Err(e) if not_found(&e) => {}
            Err(e) => notes.push(format!(
                "pq-doctor: skipping {kind} resources: {}",
                short(&e)
            )),
        }
    }
    gateways(&gw, &serde_json::json!({ "items": route_items }), f, d);
}

/// The API has no such resource (HTTP 404): not OpenShift, for Routes.
pub fn not_found(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("HTTP 404")
}

const ROUTES: &str = "/apis/route.openshift.io/v1";

/// List Routes through `get` at `path`: on a cluster without the Route API
/// nothing, quietly; any other error is a note. Whether the API exists comes
/// from discovery (`/apis/route.openshift.io/v1`), which every authenticated
/// client may read: some API servers answer a list of a group that isn't
/// installed with 403 rather than 404 when the role doesn't cover it, which
/// would otherwise read as "OpenShift without the permission".
fn list_routes(
    get: &dyn Fn(&str) -> Result<Value>,
    path: &str,
    f: &Filter,
    d: &mut Discovery,
    notes: &mut Vec<String>,
) {
    if let Err(e) = get(ROUTES) {
        if not_found(&e) {
            return;
        }
    }
    match list_with(get, path) {
        Ok(list) => routes(&list, f, d),
        Err(e) if not_found(&e) => {}
        Err(e) => notes.push(format!(
            "pq-doctor: skipping OpenShift routes: {}",
            short(&e)
        )),
    }
}

/// The report's default `asset` in the cluster: the UID of the
/// `kube-system` namespace (stable for the cluster's life, the same from
/// every pod), or the API server address `api` when the namespace can't be
/// read. The second value says why, for a note.
pub fn cluster_asset(kube_system: Result<Value>, api: &str) -> (String, Option<String>) {
    let why = match kube_system {
        Ok(ns) => match s(&ns, &["metadata", "uid"]) {
            "" => "it has no metadata.uid".to_string(),
            uid => return (uid.to_string(), None),
        },
        Err(e) => format!("{e:#}"),
    };
    (
        api.to_string(),
        Some(format!(
            "pq-doctor: can't read namespace kube-system ({why}); the report's asset is the API server address {api}. \
             Grant get on namespaces/kube-system (deploy/k8s/pq-doctor.yaml does) or pass --asset."
        )),
    )
}

/// The report's default `asset` from kubectl files: the current kubeconfig
/// context, from `kubectl config current-context` output (`None` if kubectl
/// is missing or failed, or the name isn't a valid asset: then the hostname).
pub fn context_asset(kubectl_output: Option<&str>) -> Option<String> {
    crate::identity::parse_asset(kubectl_output?.trim()).ok()
}

/// `kubectl config current-context`: reads the local kubeconfig, no network.
pub fn current_context() -> Option<String> {
    let out = std::process::Command::new("kubectl")
        .args(["config", "current-context"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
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

    pub fn get(&self, path: &str) -> Result<Value> {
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
        match (&mut stream).take(64 << 20).read_to_end(&mut buf) {
            Ok(n) if n == 64 << 20 => bail!("GET {path}: response over the 64 MiB limit"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e.into()),
        }
        parse_http(&buf).with_context(|| format!("GET {path}"))
    }

    /// The API server as `host:port`.
    pub fn api(&self) -> String {
        crate::identity::endpoint(&self.host, self.port)
    }

    /// [`cluster_asset`] for this cluster: one GET of the kube-system namespace.
    pub fn cluster_asset(&self) -> (String, Option<String>) {
        cluster_asset(self.get("/api/v1/namespaces/kube-system"), &self.api())
    }
}

/// GET a list through `get`, following `continue` tokens.
pub fn list_with(get: &dyn Fn(&str) -> Result<Value>, path: &str) -> Result<Value> {
    let mut all = Vec::new();
    let mut cont = String::new();
    let mut pages = 0u32;
    loop {
        pages += 1;
        if pages > 200 {
            bail!("{path}: too many paginated API responses (over 200 pages)");
        }
        if all.len() > 1_000_000 {
            bail!("{path}: too many items returned (over 1000000)");
        }
        let mut p = format!("{path}?limit=500");
        if !cont.is_empty() {
            p.push_str("&continue=");
            p.push_str(&urlencode(&cont));
        }
        let page = get(&p)?;
        all.extend(items(&page).iter().cloned());
        cont = s(&page, &["metadata", "continue"]).to_string();
        if cont.is_empty() {
            break;
        }
    }
    Ok(serde_json::json!({ "items": all }))
}

/// The API refused: HTTP 403 (RBAC).
pub fn forbidden(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("HTTP 403")
}

/// The pod's own namespace, from its service account.
pub fn own_namespace() -> Option<String> {
    std::fs::read_to_string(Path::new(SA_DIR).join("namespace"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// How much of the cluster discovery could list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Every namespace (a ClusterRole).
    Cluster,
    /// Only these namespaces: cluster-wide lists were refused (a Role, as in
    /// deploy/k8s/pq-doctor-namespaced.yaml).
    Namespaces(Vec<String>),
}

/// List Services (and Ingresses and OpenShift Routes, unless
/// `no_ingresses`) through `get`:
/// cluster-wide, or, when that is refused with 403, in the namespaces given
/// with --namespace, else the pod's own (`own_ns`). Returns what was
/// reached and notes for stderr.
pub fn discover(
    get: &dyn Fn(&str) -> Result<Value>,
    f: &Filter,
    own_ns: Option<&str>,
    no_ingresses: bool,
    d: &mut Discovery,
) -> Result<(Reach, Vec<String>)> {
    let mut notes = Vec::new();
    let reach = match list_with(get, "/api/v1/services") {
        Ok(list) => {
            services(&list, f, d);
            if !no_ingresses {
                match list_with(get, "/apis/networking.k8s.io/v1/ingresses") {
                    Ok(list) => ingresses(&list, f, d),
                    Err(e) => notes.push(format!("pq-doctor: skipping ingresses: {e:#}")),
                }
                list_routes(get, &format!("{ROUTES}/routes"), f, d, &mut notes);
                list_gateways_api(get, None, f, d, &mut notes);
            }
            Reach::Cluster
        }
        Err(e) if forbidden(&e) => {
            let namespaces: Vec<String> = if f.namespaces.is_empty() {
                match own_ns {
                    Some(ns) => vec![ns.to_string()],
                    None => {
                        return Err(e.context(
                            "listing Services cluster-wide was refused, and the pod's namespace is unknown: pass --namespace",
                        ))
                    }
                }
            } else {
                f.namespaces.clone()
            };
            notes.push(format!(
                "pq-doctor: can't list Services cluster-wide ({}); namespace-scoped: listing {} only",
                short(&e),
                namespaces.join(", ")
            ));
            for ns in &namespaces {
                let enc = urlencode(ns);
                let list = list_with(get, &format!("/api/v1/namespaces/{enc}/services"))
                    .with_context(|| format!("listing Services in namespace {ns}"))?;
                services(&list, f, d);
                if !no_ingresses {
                    match list_with(
                        get,
                        &format!("/apis/networking.k8s.io/v1/namespaces/{enc}/ingresses"),
                    ) {
                        Ok(list) => ingresses(&list, f, d),
                        Err(e) => notes.push(format!(
                            "pq-doctor: skipping ingresses in {ns}: {}",
                            short(&e)
                        )),
                    }
                    list_routes(
                        get,
                        &format!("{ROUTES}/namespaces/{enc}/routes"),
                        f,
                        d,
                        &mut notes,
                    );
                    list_gateways_api(get, Some(&enc), f, d, &mut notes);
                }
            }
            Reach::Namespaces(namespaces)
        }
        Err(e) => return Err(e),
    };
    Ok((reach, notes))
}

/// The innermost message of an API error ("HTTP 403: ...").
fn short(e: &anyhow::Error) -> String {
    e.root_cause().to_string()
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
    fn openshift_routes() {
        let list = json!({"items": [
            {"metadata": {"name": "shop", "namespace": "shop"},
             "spec": {"host": "shop.apps.example.com", "to": {"kind": "Service", "name": "web"},
                      "tls": {"termination": "edge", "insecureEdgeTerminationPolicy": "Redirect"}}},
            {"metadata": {"name": "api", "namespace": "shop"},
             "spec": {"host": "api.apps.example.com", "tls": {"termination": "passthrough"}}},
            {"metadata": {"name": "plain", "namespace": "shop"},
             "spec": {"host": "plain.apps.example.com"}},
            {"metadata": {"name": "dup", "namespace": "other"},
             "spec": {"host": "seen.example.com", "tls": {"termination": "reencrypt"}}},
            {"metadata": {"name": "nohost", "namespace": "shop"}, "spec": {"tls": {}}}
        ]});
        let mut d = Discovery::default();
        // An Ingress already gave this host.
        d.targets.push(Target::new(
            Kind::Tls(StartTls::None),
            "seen.example.com",
            443,
        ));
        routes(&list, &all(), &mut d);
        let got: Vec<String> = d.targets.iter().skip(1).map(|t| t.label()).collect();
        assert_eq!(
            got,
            [
                "route shop/shop shop.apps.example.com (edge)",
                "route shop/api api.apps.example.com (passthrough)"
            ]
        );
        assert_eq!(d.targets[1].sni.as_deref(), Some("shop.apps.example.com"));
        assert_eq!(d.targets[1].port, 443);
        assert_eq!(
            d.skipped,
            ["shop/plain plain.apps.example.com (route without TLS)"]
        );
    }

    fn gateway_fixture() -> (Value, Value) {
        let gws = json!({"items": [
            {"metadata": {"name": "prod-gw", "namespace": "shop"},
             "spec": {"listeners": [
                 {"name": "https", "port": 443, "protocol": "HTTPS", "hostname": "*.shop.example.com"},
                 {"name": "tls", "port": 8443, "protocol": "TLS", "hostname": "secure.shop.example.com"},
                 {"name": "http", "port": 80, "protocol": "HTTP", "hostname": "shop.example.com"},
                 {"name": "tcp", "port": 9000, "protocol": "TCP", "hostname": "db.shop.example.com"},
                 {"name": "noport", "protocol": "HTTPS", "hostname": "x.shop.example.com"}
             ]}},
            {"metadata": {"name": "edge", "namespace": "edge"},
             "spec": {"listeners": [{"name": "https", "port": 443, "protocol": "HTTPS"}]},
             "status": {"addresses": [{"type": "IPAddress", "value": "192.0.2.10"}]}}
        ]});
        let routes = json!({"kind": "List", "items": [
            {"kind": "HTTPRoute", "metadata": {"name": "web", "namespace": "shop"},
             "spec": {"parentRefs": [{"name": "prod-gw", "sectionName": "https"}],
                      "hostnames": ["shop.example.com", "*.wild.example.com"]}},
            {"kind": "TLSRoute", "metadata": {"name": "db", "namespace": "shop"},
             "spec": {"parentRefs": [{"name": "prod-gw", "sectionName": "tls"}],
                      "hostnames": ["db.shop.example.com"]}},
            {"kind": "GRPCRoute", "metadata": {"name": "grpc", "namespace": "other"},
             "spec": {"parentRefs": [{"name": "prod-gw", "namespace": "shop", "sectionName": "tls"}],
                      "hostnames": ["other.example.com"]}}
        ]});
        (gws, routes)
    }

    #[test]
    fn gateway_api_listeners_hosts_and_addresses() {
        let (gws, routes) = gateway_fixture();
        let mut d = Discovery::default();
        gateways(&gws, &routes, &all(), &mut d);
        let got: Vec<(String, u16, Option<String>)> = d
            .targets
            .iter()
            .map(|t| (t.label(), t.port, t.sni.clone()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "gateway shop/prod-gw shop.example.com:443".into(),
                    443,
                    Some("shop.example.com".into())
                ),
                (
                    "gateway shop/prod-gw secure.shop.example.com:8443".into(),
                    8443,
                    Some("secure.shop.example.com".into())
                ),
                (
                    "gateway shop/prod-gw db.shop.example.com:8443".into(),
                    8443,
                    Some("db.shop.example.com".into())
                ),
                (
                    "gateway shop/prod-gw other.example.com:8443".into(),
                    8443,
                    Some("other.example.com".into())
                ),
                ("gateway edge/edge 192.0.2.10:443".into(), 443, None),
            ]
        );
        assert!(d
            .targets
            .iter()
            .all(|t| t.kind == Kind::Tls(StartTls::None)));
        assert_eq!(crate::target::check_for(&d.targets[0]), "ingress");
        assert_eq!(
            d.skipped,
            [
                "shop/prod-gw listener https *.wild.example.com (wildcard)",
                "shop/prod-gw listener http:80 (HTTP)",
                "shop/prod-gw listener tcp:9000 (TCP)",
                "shop/prod-gw listener noport (no port)",
            ]
        );

        // Namespace filter applies to Gateways and their routes.
        let f = Filter {
            namespaces: vec!["shop".into()],
            exclude_namespaces: vec![],
            all_ports: false,
        };
        let mut d = Discovery::default();
        gateways(&gws, &routes, &f, &mut d);
        assert_eq!(d.targets.len(), 3);
        assert!(d
            .targets
            .iter()
            .all(|t| !t.host.contains("edge") && t.host.as_str() != "other.example.com"));
    }

    #[test]
    fn gateway_api_from_the_api_and_without_it() {
        const DISCOVERY: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"kind\":\"APIResourceList\",\"resources\":[{\"name\":\"gateways\"}]}";
        const GATEWAY: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"metadata\":{\"name\":\"gw\",\"namespace\":\"shop\"},\"spec\":{\"listeners\":[{\"name\":\"https\",\"port\":443,\"protocol\":\"HTTPS\",\"hostname\":\"gw.example.com\"}]}}]}";
        const ROUTE: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"kind\":\"HTTPRoute\",\"metadata\":{\"name\":\"web\",\"namespace\":\"shop\"},\"spec\":{\"parentRefs\":[{\"name\":\"gw\"}],\"hostnames\":[\"app.example.com\"]}}]}";
        let get = api(vec![
            (
                "/api/v1/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            ("/apis/gateway.networking.k8s.io/v1/gateways?", GATEWAY),
            ("/apis/gateway.networking.k8s.io/v1/httproutes?", ROUTE),
            (
                "/apis/gateway.networking.k8s.io/v1/grpcroutes?",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/tlsroutes?",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            ),
            ("/apis/gateway.networking.k8s.io/v1", DISCOVERY),
        ]);
        let mut d = Discovery::default();
        let (_, notes) = discover(&get, &all(), None, false, &mut d).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        let hosts: Vec<&str> = d.targets.iter().map(|t| t.host.as_str()).collect();
        assert_eq!(hosts, ["gw.example.com", "app.example.com"]);

        // Present CRDs but an old role without list: one note, no failure.
        let get = api(vec![
            (
                "/api/v1/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            ("/apis/gateway.networking.k8s.io/v1/gateways?", FORBIDDEN),
            ("/apis/gateway.networking.k8s.io/v1", DISCOVERY),
        ]);
        let (_, notes) = discover(&get, &all(), None, false, &mut Discovery::default()).unwrap();
        assert!(notes[0].contains("skipping Gateway API"), "{notes:?}");

        // No Gateway API CRDs: no request beyond discovery and no note.
        let get = api(vec![
            (
                "/api/v1/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
        ]);
        let (_, notes) = discover(&get, &all(), None, false, &mut Discovery::default()).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn gateway_api_namespace_scoped() {
        const DISCOVERY: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"kind\":\"APIResourceList\"}";
        const GATEWAY: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"metadata\":{\"name\":\"gw\",\"namespace\":\"shop\"},\"spec\":{\"listeners\":[{\"name\":\"https\",\"port\":443,\"protocol\":\"HTTPS\",\"hostname\":\"gw.example.com\"}]}}]}";
        let get = api(vec![
            ("/api/v1/services?", FORBIDDEN),
            (
                "/api/v1/namespaces/shop/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/namespaces/shop/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways?",
                GATEWAY,
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/namespaces/shop/grpcroutes?",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/namespaces/shop/tlsroutes?",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            ),
            ("/apis/gateway.networking.k8s.io/v1", DISCOVERY),
        ]);
        let mut d = Discovery::default();
        let (reach, notes) = discover(&get, &all(), Some("shop"), false, &mut d).unwrap();
        assert_eq!(reach, Reach::Namespaces(vec!["shop".into()]));
        assert!(
            notes.iter().any(|n| n.contains("namespace-scoped")),
            "{notes:?}"
        );
        assert_eq!(d.targets.len(), 1);
        assert_eq!(d.targets[0].host, "gw.example.com");
    }

    #[test]
    fn routes_from_the_api_and_without_it() {
        const GROUP: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"kind\":\"APIResourceList\",\"groupVersion\":\"route.openshift.io/v1\",\"resources\":[{\"name\":\"routes\"}]}";
        const ROUTE: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"metadata\":{\"name\":\"r\",\"namespace\":\"shop\"},\"spec\":{\"host\":\"r.apps.example.com\",\"tls\":{\"termination\":\"edge\"}}}]}";
        let get = api(vec![
            (
                "/api/v1/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            ("/apis/route.openshift.io/v1/routes?", ROUTE),
            ("/apis/route.openshift.io/v1", GROUP),
        ]);
        let mut d = Discovery::default();
        let (_, notes) = discover(&get, &all(), None, false, &mut d).unwrap();
        assert!(notes.is_empty());
        assert_eq!(d.targets[0].host, "r.apps.example.com");

        // Plain Kubernetes: the Route API is a 404, and that's no note.
        let get = api(vec![
            ("/api/v1/services?", b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}"),
            ("/apis/networking.k8s.io/v1/ingresses?", b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}"),
            ("/apis/route.openshift.io/v1/routes?", b"HTTP/1.1 404 Not Found\r\n\r\n{\"message\":\"the server could not find the requested resource\"}"),
        ]);
        let (_, notes) = discover(&get, &all(), None, false, &mut Discovery::default()).unwrap();
        assert!(notes.is_empty(), "{notes:?}");

        // OpenShift without `list routes` in the role: a note.
        let get = api(vec![
            (
                "/api/v1/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            ("/apis/route.openshift.io/v1/routes?", FORBIDDEN),
            ("/apis/route.openshift.io/v1", GROUP),
        ]);
        let (_, notes) = discover(&get, &all(), None, false, &mut Discovery::default()).unwrap();
        assert!(notes[0].contains("skipping OpenShift routes"), "{notes:?}");

        // Plain Kubernetes whose API server answers the Routes list with 403
        // (seen on k3s): discovery says there's no Route API, so no note.
        let get = api(vec![
            (
                "/api/v1/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/ingresses?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            ("/apis/route.openshift.io/v1/routes?", FORBIDDEN),
            (
                "/apis/route.openshift.io/v1",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            ),
        ]);
        let (_, notes) = discover(&get, &all(), None, false, &mut Discovery::default()).unwrap();
        assert!(notes.is_empty(), "{notes:?}");

        // --no-ingresses: no Route request either.
        let asked = std::cell::RefCell::new(Vec::<String>::new());
        let get = |p: &str| {
            asked.borrow_mut().push(p.to_string());
            parse_http(b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}")
        };
        discover(&get, &all(), None, true, &mut Discovery::default()).unwrap();
        assert!(asked
            .borrow()
            .iter()
            .all(|p| !p.contains("route") && !p.contains("gateway.networking")));
    }

    #[test]
    fn openshift_manifest_fits_restricted_scc() {
        let m: String = include_str!("../deploy/k8s/pq-doctor-openshift.yaml")
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        // restricted-v2 assigns the UID from the namespace's range: none fixed.
        assert!(!m.contains("runAsUser") && !m.contains("runAsGroup") && !m.contains("fsGroup"));
        assert!(m.contains("runAsNonRoot: true"));
        assert!(m.contains("type: RuntimeDefault"));
        assert!(m.contains("drop: [\"ALL\"]"));
        assert!(m.contains("readOnlyRootFilesystem: true"));
        assert!(m.contains("allowPrivilegeEscalation: false"));
        assert!(m.contains("route.openshift.io") && m.contains("resources: [\"routes\"]"));
        assert!(m.contains("gateway.networking.k8s.io") && m.contains("\"gateways\""));
        assert!(!m.contains("\"watch\"") && !m.contains("\"create\"") && !m.contains("\"*\""));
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
    fn cluster_asset_is_the_kube_system_uid_or_the_api() {
        let ns = json!({"kind": "Namespace", "metadata": {"name": "kube-system",
                        "uid": "5a7c1f2e-0b1d-4c8e-9f3a-2d6e8b4c1a90"}});
        assert_eq!(
            cluster_asset(Ok(ns), "10.96.0.1:443"),
            ("5a7c1f2e-0b1d-4c8e-9f3a-2d6e8b4c1a90".to_string(), None)
        );
        // An older manifest without the rule: 403, so the API address.
        let denied = parse_http(
            b"HTTP/1.1 403 Forbidden\r\n\r\n{\"message\":\"namespaces \\\"kube-system\\\" is forbidden\"}",
        );
        let (asset, note) = cluster_asset(denied, "10.96.0.1:443");
        assert_eq!(asset, "10.96.0.1:443");
        let note = note.unwrap();
        assert!(note.contains("403") && note.contains("--asset"), "{note}");
        let (asset, note) = cluster_asset(Ok(json!({"metadata": {}})), "[fd00::1]:443");
        assert_eq!(asset, "[fd00::1]:443");
        assert!(note.unwrap().contains("no metadata.uid"));
    }

    #[test]
    fn context_asset_from_kubectl() {
        assert_eq!(
            context_asset(Some("prod-eu-west\n")).as_deref(),
            Some("prod-eu-west")
        );
        assert_eq!(
            context_asset(Some("arn:aws:eks:eu-west-1:123456789012:cluster/prod\n")).as_deref(),
            Some("arn:aws:eks:eu-west-1:123456789012:cluster/prod")
        );
        // No kubectl, no context, or a name that isn't a valid asset: the hostname.
        assert_eq!(context_asset(None), None);
        assert_eq!(context_asset(Some("\n")), None);
        assert_eq!(context_asset(Some(&"x".repeat(300))), None);
    }

    fn api(routes: Vec<(&'static str, &'static [u8])>) -> impl Fn(&str) -> Result<Value> {
        move |path: &str| {
            // Plain Kubernetes, unless a test says otherwise: no Route API and
            // no Gateway API CRDs.
            const NO_ROUTES: (&str, &[u8]) = (
                "/apis/route.openshift.io/",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            );
            const NO_GATEWAYS: (&str, &[u8]) = (
                "/apis/gateway.networking.k8s.io/",
                b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            );
            let (_, raw) = routes
                .iter()
                .chain(std::iter::once(&NO_ROUTES))
                .chain(std::iter::once(&NO_GATEWAYS))
                .find(|(p, _)| path.starts_with(p))
                .unwrap_or_else(|| panic!("unexpected GET {path}"));
            parse_http(raw).with_context(|| format!("GET {path}"))
        }
    }

    const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\n{\"message\":\"services is forbidden: User \\\"system:serviceaccount:shop:pq-doctor\\\" cannot list resource \\\"services\\\" in API group \\\"\\\" at the cluster scope\"}";

    #[test]
    fn cluster_wide_when_allowed() {
        let get = api(vec![
            ("/api/v1/services?", b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"metadata\":{\"name\":\"db\",\"namespace\":\"shop\"},\"spec\":{\"ports\":[{\"port\":5432}]}}]}"),
            ("/apis/networking.k8s.io/v1/ingresses?", b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}"),
        ]);
        let mut d = Discovery::default();
        let (reach, notes) = discover(&get, &all(), Some("pq-doctor"), false, &mut d).unwrap();
        assert_eq!(reach, Reach::Cluster);
        assert!(notes.is_empty());
        assert_eq!(d.targets.len(), 1);
    }

    #[test]
    fn namespace_scoped_fallback_on_403() {
        let get = api(vec![
            ("/api/v1/services?", FORBIDDEN),
            ("/api/v1/namespaces/shop/services?", b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"metadata\":{\"name\":\"db\",\"namespace\":\"shop\"},\"spec\":{\"ports\":[{\"port\":5432}]}}]}"),
            ("/apis/networking.k8s.io/v1/namespaces/shop/ingresses?", b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[{\"metadata\":{\"name\":\"web\",\"namespace\":\"shop\"},\"spec\":{\"tls\":[{\"hosts\":[\"shop.example.com\"]}]}}]}"),
        ]);
        let mut d = Discovery::default();
        let (reach, notes) = discover(&get, &all(), Some("shop"), false, &mut d).unwrap();
        assert_eq!(reach, Reach::Namespaces(vec!["shop".into()]));
        assert!(
            notes[0].contains("403") && notes[0].contains("listing shop only"),
            "{notes:?}"
        );
        let hosts: Vec<&str> = d.targets.iter().map(|t| t.host.as_str()).collect();
        assert_eq!(hosts, ["db.shop.svc", "shop.example.com"]);

        // --namespace names the namespaces to fall back to.
        let get = api(vec![
            ("/api/v1/services?", FORBIDDEN),
            (
                "/api/v1/namespaces/shop/services?",
                b"HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}",
            ),
            (
                "/apis/networking.k8s.io/v1/namespaces/shop/ingresses?",
                FORBIDDEN,
            ),
        ]);
        let f = Filter {
            namespaces: vec!["shop".into()],
            exclude_namespaces: vec![],
            all_ports: false,
        };
        let mut d = Discovery::default();
        let (reach, notes) = discover(&get, &f, Some("elsewhere"), false, &mut d).unwrap();
        assert_eq!(reach, Reach::Namespaces(vec!["shop".into()]));
        assert!(notes[1].contains("skipping ingresses in shop"), "{notes:?}");

        // No namespace to fall back to: the 403, with what to do.
        let get = api(vec![("/api/v1/services?", FORBIDDEN)]);
        let e = discover(&get, &all(), None, true, &mut Discovery::default()).unwrap_err();
        assert!(format!("{e:#}").contains("pass --namespace"), "{e:#}");

        // Other errors are not a reason to fall back.
        let get = api(vec![(
            "/api/v1/services?",
            b"HTTP/1.1 401 Unauthorized\r\n\r\n{}",
        )]);
        assert!(discover(&get, &all(), Some("shop"), true, &mut Discovery::default()).is_err());
    }

    #[test]
    fn namespaced_manifest_has_no_cluster_scope() {
        let m: String = include_str!("../deploy/k8s/pq-doctor-namespaced.yaml")
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !m.contains("ClusterRole"),
            "the namespaced manifest must not use ClusterRole"
        );
        assert!(m.contains("kind: Role") && m.contains("kind: RoleBinding"));
        assert!(!m.contains("namespaces"), "no access to namespace objects");
        assert!(m.contains("verbs: [\"list\"]") && !m.contains("\"get\"") && !m.contains("watch"));
    }

    #[test]
    fn continue_token_encoding() {
        assert_eq!(urlencode("eyJ2Ijoi=+/"), "eyJ2Ijoi%3D%2B%2F");
    }
}
