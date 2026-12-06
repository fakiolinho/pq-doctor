//! `pq-doctor mesh`: the service mesh's own mTLS between services
//! (east-west), which never reaches pq-doctor's probes. Judged from the
//! control plane's version and configuration, read through the Kubernetes
//! API (Deployments, DaemonSets and StatefulSets in the mesh namespaces,
//! and Consul's Mesh resources) or from kubectl JSON. Every verdict is
//! inferred: PQ ready only when the version supports ML-KEM *and* the
//! configuration turns it on (or it is on by default).
//!
//! Sources, checked 2026-12:
//! - Istio 1.27 added `COMPLIANCE_POLICY=pqc` (TLS 1.3 with X25519MLKEM768
//!   for mesh mTLS, gateways and istiod's xDS):
//!   https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/
//!   (ambient: set it on ztunnel too;
//!   https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.3/html/installing/ossm-pqc-install).
//!   `meshConfig.tlsDefaults.ecdhCurves` doesn't apply to mesh mTLS
//!   (https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/).
//! - Linkerd 2.19 (edge-25.10.7; Buoyant Enterprise 2.19) uses ML-KEM-768
//!   by default between meshed pods: https://linkerd.io/2025/10/31/announcing-linkerd-2.19/
//!   and https://linkerd.io/releases/ . 2.18 (edge-25.4.4) used ring.
//! - Consul 2.1+: mesh config entry `TLS.Incoming/Outgoing.ECDHCurves`
//!   (Kubernetes Mesh `spec.tls.incoming/outgoing.ecdhCurves`); with a
//!   TLS 1.3 minimum and no list, `["X25519MLKEM768","X25519"]`:
//!   https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum

use anyhow::Result;
use serde_json::Value;

use crate::heal::{Remedy, Step};
use crate::report::{Finding, Status};

/// The namespaces looked in by default.
pub const NAMESPACES: &[&str] = &["istio-system", "linkerd", "consul"];

/// One container of a workload's pod template.
#[derive(Debug, Clone, Default)]
pub struct Container {
    pub name: String,
    pub image: String,
    /// Literal env values only (`valueFrom` is left out).
    pub env: Vec<(String, String)>,
    pub args: Vec<String>,
}

impl Container {
    fn env(&self, k: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
}

/// A Deployment, DaemonSet or StatefulSet.
#[derive(Debug, Clone, Default)]
pub struct Workload {
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub containers: Vec<Container>,
}

/// Consul's mesh-wide TLS settings (a Mesh resource or config entry).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConsulTls {
    pub incoming_min: String,
    pub incoming_curves: Vec<String>,
    pub outgoing_min: String,
    pub outgoing_curves: Vec<String>,
}

/// What was read.
#[derive(Debug, Default)]
pub struct Objects {
    pub workloads: Vec<Workload>,
    pub consul_mesh: Option<ConsulTls>,
}

fn s<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path).and_then(Value::as_str).unwrap_or("")
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

impl Objects {
    /// Add kubectl JSON: a List (`kubectl get deploy,ds,sts -o json`), one
    /// object, a Consul Mesh resource, or `consul config read -kind mesh
    /// -name mesh` output. Other kinds are ignored.
    pub fn ingest(&mut self, v: &Value) {
        if let Some(items) = v.get("items").and_then(Value::as_array) {
            for i in items {
                self.ingest(i);
            }
            return;
        }
        let kind = s(v, "/kind");
        match kind {
            "Deployment" | "DaemonSet" | "StatefulSet" => {
                let containers = v
                    .pointer("/spec/template/spec/containers")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                    .iter()
                    .map(|c| Container {
                        name: s(c, "/name").into(),
                        image: s(c, "/image").into(),
                        env: c
                            .get("env")
                            .and_then(Value::as_array)
                            .map(Vec::as_slice)
                            .unwrap_or(&[])
                            .iter()
                            .filter_map(|e| {
                                Some((
                                    e.get("name")?.as_str()?.to_string(),
                                    e.get("value")?.as_str()?.to_string(),
                                ))
                            })
                            .collect(),
                        args: strs(c.get("args")),
                    })
                    .collect();
                self.workloads.push(Workload {
                    kind: kind.into(),
                    namespace: s(v, "/metadata/namespace").into(),
                    name: s(v, "/metadata/name").into(),
                    containers,
                });
            }
            // consul.hashicorp.com/v1alpha1 Mesh
            "Mesh" if s(v, "/apiVersion").starts_with("consul.hashicorp.com/") => {
                self.consul_mesh = Some(ConsulTls {
                    incoming_min: s(v, "/spec/tls/incoming/tlsMinVersion").into(),
                    incoming_curves: strs(v.pointer("/spec/tls/incoming/ecdhCurves")),
                    outgoing_min: s(v, "/spec/tls/outgoing/tlsMinVersion").into(),
                    outgoing_curves: strs(v.pointer("/spec/tls/outgoing/ecdhCurves")),
                });
            }
            _ => {
                // `consul config read -kind mesh -name mesh` (the config entry).
                if v.get("Kind").and_then(Value::as_str) == Some("mesh") {
                    self.consul_mesh = Some(ConsulTls {
                        incoming_min: s(v, "/TLS/Incoming/TLSMinVersion").into(),
                        incoming_curves: strs(v.pointer("/TLS/Incoming/ECDHCurves")),
                        outgoing_min: s(v, "/TLS/Outgoing/TLSMinVersion").into(),
                        outgoing_curves: strs(v.pointer("/TLS/Outgoing/ECDHCurves")),
                    });
                }
            }
        }
    }
}

/// The tag of an image reference (`docker.io/istio/pilot:1.27.1-distroless`
/// → `1.27.1-distroless`), without a digest.
pub fn tag(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or("");
    let last = image.rsplit('/').next().unwrap_or("");
    last.split_once(':').map(|(_, t)| t).unwrap_or("")
}

/// The first `major.minor[.patch]` in a tag (`v1.27.1-distroless`).
pub fn semver(t: &str) -> Option<(u32, u32, u32)> {
    let t = t.trim_start_matches('v');
    let core = t.split(['-', '+', '_']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u32>().ok());
    let major = parts.next()??;
    let minor = parts.next()??;
    let patch = parts.next().flatten().unwrap_or(0);
    Some((major, minor, patch))
}

fn ver((a, b, c): (u32, u32, u32)) -> String {
    format!("{a}.{b}.{c}")
}

/// The Istio verdict: istiod's version and `COMPLIANCE_POLICY`, and
/// ztunnel's (ambient mode) when there is one.
pub fn istio(
    istiod_image: &str,
    istiod_policy: Option<&str>,
    ztunnel: Option<Option<&str>>,
) -> (Status, String) {
    let Some(v) = semver(tag(istiod_image)) else {
        return (
            Status::Unknown,
            format!("istiod's image {istiod_image} has no version in its tag; pq-doctor can't tell which Istio this is"),
        );
    };
    let pqc = |p: Option<&str>| p.is_some_and(|p| p.eq_ignore_ascii_case("pqc"));
    if v < (1, 27, 0) {
        return (
            Status::NotPq,
            format!(
                "Istio {}: no post-quantum option for mesh mTLS (COMPLIANCE_POLICY=pqc arrived in 1.27) (inferred)",
                ver(v)
            ),
        );
    }
    let zt_note = match ztunnel {
        None => String::new(),
        Some(p) if pqc(p) => " and on ztunnel (ambient)".into(),
        Some(_) => String::new(),
    };
    match (pqc(istiod_policy), ztunnel) {
        (true, Some(z)) if !pqc(z) => (
            Status::Partial,
            format!(
                "Istio {}: COMPLIANCE_POLICY=pqc on istiod, so sidecar mTLS uses X25519MLKEM768, but not on ztunnel: ambient (ztunnel) traffic isn't covered (inferred)",
                ver(v)
            ),
        ),
        (true, _) => (
            Status::Pq,
            format!(
                "Istio {}: COMPLIANCE_POLICY=pqc on istiod{zt_note}: mesh mTLS is TLS 1.3 with X25519MLKEM768 (inferred)",
                ver(v)
            ),
        ),
        (false, _) => (
            Status::Unknown,
            format!(
                "Istio {}: supports COMPLIANCE_POLICY=pqc, but it isn't set on istiod{}; without it the mesh mTLS groups are the proxies' build defaults, which pq-doctor can't see. Set it to be sure (inferred)",
                ver(v),
                match istiod_policy {
                    Some(p) if !p.is_empty() => format!(" (it is {p})"),
                    _ => String::new(),
                }
            ),
        ),
    }
}

/// The Linkerd verdict from the proxy's (or control plane's) image tag:
/// `edge-25.10.7`, `enterprise-2.19.1`, `stable-2.14.10`.
pub fn linkerd(image: &str) -> (Status, String) {
    let t = tag(image);
    let restart = " Meshed workloads run the proxy version injected at their last restart.";
    if let Some(e) = t.strip_prefix("edge-") {
        let Some(v) = semver(e) else {
            return (
                Status::Unknown,
                format!("Linkerd {t}: unreadable edge version"),
            );
        };
        return if v >= (25, 10, 7) {
            (
                Status::Pq,
                format!("Linkerd {t} (2.19 or later): the proxy uses ML-KEM-768 by default between meshed pods (inferred).{restart}"),
            )
        } else if v <= (25, 4, 4) {
            (
                Status::NotPq,
                format!("Linkerd {t} (2.18 or earlier): the proxy's key exchange is classical; ML-KEM came with 2.19 (edge-25.10.7) (inferred).{restart}"),
            )
        } else {
            (
                Status::Unknown,
                format!("Linkerd {t}: between 2.18 (edge-25.4.4, classical) and 2.19 (edge-25.10.7, ML-KEM-768 by default); which edge release switched isn't documented"),
            )
        };
    }
    for prefix in ["enterprise-", "stable-"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            if let Some(v) = semver(rest) {
                return if v >= (2, 19, 0) {
                    (
                        Status::Pq,
                        format!("Linkerd {t}: 2.19 or later uses ML-KEM-768 by default between meshed pods (inferred).{restart}"),
                    )
                } else {
                    (
                        Status::NotPq,
                        format!("Linkerd {t}: before 2.19 the proxy's key exchange is classical (inferred).{restart}"),
                    )
                };
            }
        }
    }
    (
        Status::Unknown,
        format!("Linkerd proxy image {image}: pq-doctor can't read its version from the tag"),
    )
}

/// Does one direction of Consul's mesh TLS ask for ML-KEM?
fn consul_dir(min: &str, curves: &[String]) -> bool {
    if curves.is_empty() {
        min.eq_ignore_ascii_case("TLSv1_3")
    } else {
        curves.iter().any(|c| c == "X25519MLKEM768")
    }
}

/// The Consul verdict: the server version and the mesh's TLS settings.
pub fn consul(
    server_image: Option<&str>,
    tls: Option<&ConsulTls>,
    dataplane: Option<&str>,
) -> (Status, String) {
    let version = server_image.and_then(|i| semver(tag(i)));
    let dp = dataplane
        .map(|d| format!("; consul-dataplane {}", tag(d)))
        .unwrap_or_default();
    let (inc, out) = tls
        .map(|t| {
            (
                consul_dir(&t.incoming_min, &t.incoming_curves),
                consul_dir(&t.outgoing_min, &t.outgoing_curves),
            )
        })
        .unwrap_or((false, false));
    let envoy = " The dataplane's Envoy must also support X25519MLKEM768 (HashiCorp tested BoringSSL Envoy 1.37.6, 1.38.4, 1.39.1)";
    match version {
        None => (
            Status::Unknown,
            format!(
                "Consul server version unknown{}{dp}: post-quantum mesh TLS needs Consul 2.1 or later",
                if inc && out {
                    "; the mesh TLS settings ask for X25519MLKEM768"
                } else {
                    ""
                }
            ),
        ),
        Some(v) if v < (2, 1, 0) => (
            Status::NotPq,
            format!(
                "Consul {}{dp}: no post-quantum mesh TLS before 2.1 (inferred)",
                ver(v)
            ),
        ),
        Some(v) => match (inc, out) {
            (true, true) => (
                Status::Pq,
                format!(
                    "Consul {}{dp}: mesh TLS asks for X25519MLKEM768 both ways (ECDHCurves, or a TLS 1.3 minimum with no list) (inferred).{envoy}",
                    ver(v)
                ),
            ),
            (true, false) | (false, true) => (
                Status::Partial,
                format!(
                    "Consul {}{dp}: X25519MLKEM768 on {} mesh TLS only (inferred).{envoy}",
                    ver(v),
                    if inc { "incoming" } else { "outgoing" }
                ),
            ),
            (false, false) => (
                Status::Unknown,
                format!(
                    "Consul {}{dp}: supports post-quantum mesh TLS, but the mesh's TLS settings {}; the groups are then the Envoy build's defaults, which pq-doctor can't see",
                    ver(v),
                    if tls.is_some() {
                        "don't ask for it"
                    } else {
                        "weren't read (no Mesh resource or config entry)"
                    }
                ),
            ),
        },
    }
}

fn is_istiod(w: &Workload) -> bool {
    w.kind == "Deployment" && (w.name == "istiod" || w.name.starts_with("istiod-"))
}

/// The rows: one per mesh found. An info row if none was.
pub fn findings(o: &Objects, looked_in: &[String]) -> Vec<Finding> {
    let mut rows = Vec::new();
    let ztunnel = o
        .workloads
        .iter()
        .find(|w| w.kind == "DaemonSet" && w.name == "ztunnel")
        .and_then(|w| w.containers.first());
    for w in o.workloads.iter().filter(|w| is_istiod(w)) {
        let Some(c) = w
            .containers
            .iter()
            .find(|c| c.name == "discovery")
            .or(w.containers.first())
        else {
            continue;
        };
        let (status, detail) = istio(
            &c.image,
            c.env("COMPLIANCE_POLICY"),
            ztunnel.map(|z| z.env("COMPLIANCE_POLICY")),
        );
        rows.push(
            Finding::new(
                format!("Istio mesh mTLS ({}/{})", w.namespace, w.name),
                status,
                detail,
            )
            .with_check("mesh-istio"),
        );
    }
    for w in o
        .workloads
        .iter()
        .filter(|w| w.kind == "Deployment" && w.name == "linkerd-destination")
    {
        let Some(c) = w
            .containers
            .iter()
            .find(|c| c.name == "linkerd-proxy")
            .or_else(|| w.containers.iter().find(|c| c.name == "destination"))
        else {
            continue;
        };
        let (status, detail) = linkerd(&c.image);
        rows.push(
            Finding::new(
                format!("Linkerd mesh mTLS ({})", w.namespace),
                status,
                detail,
            )
            .with_check("mesh-linkerd"),
        );
    }
    let is_server = |img: &str| {
        let repo = img.split(':').next().unwrap_or("");
        repo.ends_with("/consul") || repo.ends_with("/consul-enterprise") || repo == "consul"
    };
    let server = o
        .workloads
        .iter()
        .filter(|w| w.kind == "StatefulSet")
        .flat_map(|w| w.containers.iter().map(move |c| (w, c)))
        .find(|(_, c)| is_server(&c.image));
    let dataplane = o
        .workloads
        .iter()
        .flat_map(|w| w.containers.iter())
        .flat_map(|c| c.args.iter())
        .find_map(|a| {
            a.split_once("consul-dataplane-image=")
                .map(|(_, i)| i.trim_matches(['"', '\'']).to_string())
        });
    if server.is_some() || o.consul_mesh.is_some() {
        let (status, detail) = consul(
            server.map(|(_, c)| c.image.as_str()),
            o.consul_mesh.as_ref(),
            dataplane.as_deref(),
        );
        let ns = server.map(|(w, _)| w.namespace.as_str()).unwrap_or("");
        rows.push(
            Finding::new(
                if ns.is_empty() {
                    "Consul service mesh TLS".to_string()
                } else {
                    format!("Consul service mesh TLS ({ns})")
                },
                status,
                detail,
            )
            .with_check("mesh-consul"),
        );
    }
    if rows.is_empty() {
        rows.push(
            Finding::new(
                "Service mesh",
                Status::Info,
                format!(
                    "no Istio (istiod), Linkerd (linkerd-destination) or Consul (server StatefulSet, Mesh) control plane found{}",
                    if looked_in.is_empty() {
                        " in the input".to_string()
                    } else {
                        format!(" in {}; --namespace names others", looked_in.join(", "))
                    }
                ),
            )
            .with_check("mesh"),
        );
    }
    rows
}

/// Read the mesh objects in `namespaces` through `get` (the Kubernetes
/// API). A namespace that doesn't exist lists nothing; Consul's Mesh CRD
/// missing (404) is fine; a refusal (403) is a note. Fails only if nothing
/// at all could be listed.
pub fn discover(
    get: &dyn Fn(&str) -> Result<Value>,
    namespaces: &[String],
    o: &mut Objects,
) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let mut ok = 0;
    let mut last = None;
    for ns in namespaces {
        let enc = crate::nomad::urlencode(ns);
        for (path, what) in [
            (
                format!("/apis/apps/v1/namespaces/{enc}/deployments"),
                "deployments",
            ),
            (
                format!("/apis/apps/v1/namespaces/{enc}/daemonsets"),
                "daemonsets",
            ),
            (
                format!("/apis/apps/v1/namespaces/{enc}/statefulsets"),
                "statefulsets",
            ),
            (
                format!("/apis/consul.hashicorp.com/v1alpha1/namespaces/{enc}/meshes"),
                "Consul meshes",
            ),
        ] {
            match crate::k8s::list_with(get, &path) {
                Ok(list) => {
                    // The list's items carry no `kind`: add it.
                    let kind = match what {
                        "deployments" => "Deployment",
                        "daemonsets" => "DaemonSet",
                        "statefulsets" => "StatefulSet",
                        _ => "Mesh",
                    };
                    for mut i in list
                        .get("items")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                    {
                        if let Some(m) = i.as_object_mut() {
                            m.entry("kind").or_insert_with(|| Value::from(kind));
                            if kind == "Mesh" {
                                m.entry("apiVersion").or_insert_with(|| {
                                    Value::from("consul.hashicorp.com/v1alpha1")
                                });
                            }
                        }
                        o.ingest(&i);
                    }
                    ok += 1;
                }
                Err(e) if crate::k8s::not_found(&e) => ok += 1,
                Err(e) => {
                    notes.push(format!(
                        "pq-doctor: can't list {what} in {ns}: {}",
                        e.root_cause()
                    ));
                    last = Some(e);
                }
            }
        }
    }
    if ok == 0 {
        if let Some(e) = last {
            return Err(e.context(
                "listing the mesh namespaces was refused: apply deploy/k8s/pq-doctor-mesh.yaml (list deployments, daemonsets, statefulsets there)",
            ));
        }
    }
    Ok(notes)
}

/// Fixes for the `mesh-*` rows.
pub fn remedy(f: &Finding) -> Option<Remedy> {
    let step = |t: &str| Step {
        text: t.into(),
        code: None,
    };
    let code = |t: &str, c: &str| Step {
        text: t.into(),
        code: Some(c.into()),
    };
    match f.check.as_str() {
        "mesh-istio" => Some(Remedy {
            summary: "Istio's mesh mTLS uses ML-KEM only with COMPLIANCE_POLICY=pqc (Istio 1.27 or later) on istiod, and on ztunnel in ambient mode.".into(),
            steps: vec![
                step("Upgrade to Istio 1.27 or later if it is older."),
                code(
                    "Set the policy on istiod (and ztunnel, for ambient), e.g. with istioctl or the Helm values:",
                    "istioctl install --set values.pilot.env.COMPLIANCE_POLICY=pqc --set values.ztunnel.env.COMPLIANCE_POLICY=pqc",
                ),
                step("It enforces TLS 1.3 with X25519MLKEM768 only: peers outside the mesh that can't do it will fail, so roll it out per cluster. Restart workloads so their proxies pick it up. Source: https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/"),
            ],
            verify: Some("pq-doctor mesh".into()),
        }),
        "mesh-linkerd" => Some(Remedy {
            summary: "Linkerd's proxy uses ML-KEM-768 by default from 2.19 (edge-25.10.7, or Buoyant Enterprise 2.19).".into(),
            steps: vec![
                code("Upgrade the control plane:", "linkerd upgrade | kubectl apply -f -"),
                code(
                    "Restart meshed workloads so they get the new proxy:",
                    "kubectl rollout restart deploy -n <namespace>",
                ),
                step("Source: https://linkerd.io/2025/10/31/announcing-linkerd-2.19/"),
            ],
            verify: Some("pq-doctor mesh".into()),
        }),
        "mesh-consul" => Some(Remedy {
            summary: "Consul's mesh TLS can use X25519MLKEM768 from Consul 2.1, when the mesh config asks for it and the dataplane's Envoy supports it.".into(),
            steps: vec![
                step("Upgrade Consul (servers and consul-dataplane) to 2.1 or later."),
                code(
                    "Ask for it both ways in the mesh config entry (on Kubernetes: the Mesh resource's spec.tls.incoming/outgoing.ecdhCurves):",
                    "Kind = \"mesh\"\nTLS {\n  Incoming { ECDHCurves = [\"X25519MLKEM768\", \"X25519\"] }\n  Outgoing { ECDHCurves = [\"X25519MLKEM768\", \"X25519\"] }\n}",
                ),
                step("Keep X25519 in the list for peers without ML-KEM. Source: https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum"),
            ],
            verify: Some("pq-doctor mesh".into()),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn deploy(ns: &str, name: &str, containers: Value) -> Value {
        json!({"apiVersion": "apps/v1", "kind": "Deployment",
               "metadata": {"name": name, "namespace": ns},
               "spec": {"template": {"spec": {"containers": containers}}}})
    }

    #[test]
    fn tags_and_versions() {
        assert_eq!(
            tag("docker.io/istio/pilot:1.27.1-distroless"),
            "1.27.1-distroless"
        );
        assert_eq!(
            tag("localhost:5000/istio/pilot:1.28.0@sha256:abc"),
            "1.28.0"
        );
        assert_eq!(tag("istio/pilot"), "");
        assert_eq!(semver("1.27.1-distroless"), Some((1, 27, 1)));
        assert_eq!(semver("v2.1"), Some((2, 1, 0)));
        assert_eq!(semver("latest"), None);
    }

    #[test]
    fn istio_verdicts() {
        let img = "docker.io/istio/pilot:1.27.2";
        assert_eq!(istio(img, Some("pqc"), None).0, Status::Pq);
        assert_eq!(istio(img, Some("pqc"), Some(Some("pqc"))).0, Status::Pq);
        assert_eq!(istio(img, Some("pqc"), Some(None)).0, Status::Partial);
        let (st, d) = istio(img, Some("fips-140-2"), None);
        assert_eq!(st, Status::Unknown);
        assert!(d.contains("it is fips-140-2"), "{d}");
        assert_eq!(
            istio("docker.io/istio/pilot:1.26.4", Some("pqc"), None).0,
            Status::NotPq
        );
        assert_eq!(istio("istio/pilot:latest", None, None).0, Status::Unknown);
        assert!(istio(img, Some("pqc"), None).1.contains("(inferred)"));
    }

    #[test]
    fn linkerd_verdicts() {
        assert_eq!(
            linkerd("cr.l5d.io/linkerd/proxy:edge-25.10.7").0,
            Status::Pq
        );
        assert_eq!(linkerd("cr.l5d.io/linkerd/proxy:edge-26.3.1").0, Status::Pq);
        assert_eq!(
            linkerd("cr.l5d.io/linkerd/proxy:edge-25.4.4").0,
            Status::NotPq
        );
        assert_eq!(
            linkerd("cr.l5d.io/linkerd/proxy:edge-25.7.1").0,
            Status::Unknown
        );
        assert_eq!(
            linkerd("ghcr.io/buoyantio/proxy:enterprise-2.19.2").0,
            Status::Pq
        );
        assert_eq!(
            linkerd("cr.l5d.io/linkerd/proxy:stable-2.14.10").0,
            Status::NotPq
        );
        assert_eq!(linkerd("cr.l5d.io/linkerd/proxy:main").0, Status::Unknown);
    }

    #[test]
    fn consul_verdicts() {
        let both = ConsulTls {
            incoming_curves: vec!["X25519MLKEM768".into(), "X25519".into()],
            outgoing_curves: vec!["X25519MLKEM768".into(), "X25519".into()],
            ..Default::default()
        };
        let img = Some("hashicorp/consul:2.1.0");
        assert_eq!(consul(img, Some(&both), None).0, Status::Pq);
        // A TLS 1.3 minimum with no list defaults to X25519MLKEM768.
        let min13 = ConsulTls {
            incoming_min: "TLSv1_3".into(),
            outgoing_min: "TLSv1_3".into(),
            ..Default::default()
        };
        assert_eq!(consul(img, Some(&min13), None).0, Status::Pq);
        let one_way = ConsulTls {
            incoming_min: "TLSv1_3".into(),
            ..Default::default()
        };
        assert_eq!(consul(img, Some(&one_way), None).0, Status::Partial);
        assert_eq!(consul(img, None, None).0, Status::Unknown);
        assert_eq!(
            consul(Some("hashicorp/consul:1.21.4"), Some(&both), None).0,
            Status::NotPq
        );
        let (st, d) = consul(None, Some(&both), Some("hashicorp/consul-dataplane:2.1.0"));
        assert_eq!(st, Status::Unknown);
        assert!(
            d.contains("consul-dataplane 2.1.0") && d.contains("ask for"),
            "{d}"
        );
    }

    #[test]
    fn rows_from_kubectl_json() {
        let mut o = Objects::default();
        o.ingest(&json!({"apiVersion": "v1", "kind": "List", "items": [
            deploy("istio-system", "istiod", json!([{"name": "discovery",
                "image": "docker.io/istio/pilot:1.27.1",
                "env": [{"name": "COMPLIANCE_POLICY", "value": "pqc"},
                        {"name": "SECRET", "valueFrom": {"secretKeyRef": {"name": "x", "key": "y"}}}]}])),
            {"kind": "DaemonSet", "metadata": {"name": "ztunnel", "namespace": "istio-system"},
             "spec": {"template": {"spec": {"containers": [{"name": "istio-proxy",
                "image": "docker.io/istio/ztunnel:1.27.1", "env": [{"name": "COMPLIANCE_POLICY", "value": "pqc"}]}]}}}},
            deploy("linkerd", "linkerd-destination", json!([
                {"name": "linkerd-proxy", "image": "cr.l5d.io/linkerd/proxy:edge-25.10.7"},
                {"name": "destination", "image": "cr.l5d.io/linkerd/controller:edge-25.10.7"}])),
            deploy("consul", "consul-connect-injector", json!([{"name": "sidecar-injector",
                "image": "hashicorp/consul-k8s-control-plane:2.1.0",
                "args": ["inject-connect", "-consul-dataplane-image=\"hashicorp/consul-dataplane:2.1.0\""]}])),
            {"kind": "StatefulSet", "metadata": {"name": "consul-server", "namespace": "consul"},
             "spec": {"template": {"spec": {"containers": [{"name": "consul", "image": "hashicorp/consul:2.1.0"}]}}}},
            deploy("default", "web", json!([{"name": "web", "image": "nginx:1.27"}]))
        ]}));
        o.ingest(
            &json!({"apiVersion": "consul.hashicorp.com/v1alpha1", "kind": "Mesh",
            "metadata": {"name": "mesh", "namespace": "consul"},
            "spec": {"tls": {"incoming": {"ecdhCurves": ["X25519MLKEM768", "X25519"]},
                             "outgoing": {"tlsMinVersion": "TLSv1_3"}}}}),
        );
        let rows = findings(&o, &[]);
        let got: Vec<(&str, Status, &str)> = rows
            .iter()
            .map(|f| (f.layer.as_str(), f.status, f.check.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "Istio mesh mTLS (istio-system/istiod)",
                    Status::Pq,
                    "mesh-istio"
                ),
                ("Linkerd mesh mTLS (linkerd)", Status::Pq, "mesh-linkerd"),
                (
                    "Consul service mesh TLS (consul)",
                    Status::Pq,
                    "mesh-consul"
                ),
            ]
        );
        assert!(rows.iter().all(|f| f.inferred()));
        assert!(rows[2].detail.contains("consul-dataplane 2.1.0"));
        // No env value from valueFrom is kept.
        assert!(o.workloads[0].containers[0].env.len() == 1);

        let none = findings(&Objects::default(), &["istio-system".into()]);
        assert_eq!(none[0].status, Status::Info);
        assert!(none[0].detail.contains("in istio-system"));
    }

    #[test]
    fn consul_config_entry() {
        let mut o = Objects::default();
        o.ingest(&json!({"Kind": "mesh", "Name": "mesh",
            "TLS": {"Incoming": {"TLSMinVersion": "TLSv1_3"}, "Outgoing": {"ECDHCurves": ["X25519MLKEM768"]}}}));
        let t = o.consul_mesh.clone().unwrap();
        assert_eq!(t.incoming_min, "TLSv1_3");
        assert_eq!(t.outgoing_curves, ["X25519MLKEM768"]);
        let rows = findings(&o, &[]);
        assert_eq!(rows[0].status, Status::Unknown);
        assert_eq!(rows[0].layer, "Consul service mesh TLS");
    }

    #[test]
    fn discovery_through_the_api() {
        let ok = |body: &str| {
            crate::k8s::parse_http(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes())
        };
        let get = |p: &str| -> Result<Value> {
            if p.starts_with("/apis/apps/v1/namespaces/istio-system/deployments") {
                ok(
                    r#"{"items":[{"metadata":{"name":"istiod","namespace":"istio-system"},"spec":{"template":{"spec":{"containers":[{"name":"discovery","image":"istio/pilot:1.28.0"}]}}}}]}"#,
                )
            } else if p.starts_with("/apis/consul.hashicorp.com/") {
                crate::k8s::parse_http(b"HTTP/1.1 404 Not Found\r\n\r\n{}")
            } else if p.starts_with("/apis/apps/v1/namespaces/linkerd/") {
                crate::k8s::parse_http(b"HTTP/1.1 403 Forbidden\r\n\r\n{\"message\":\"forbidden\"}")
            } else {
                ok(r#"{"items":[]}"#)
            }
        };
        let mut o = Objects::default();
        let ns: Vec<String> = NAMESPACES.iter().map(|s| s.to_string()).collect();
        let notes = discover(&get, &ns, &mut o).unwrap();
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes[0].contains("linkerd"));
        let rows = findings(&o, &ns);
        assert_eq!(rows[0].status, Status::Unknown);

        // Everything refused: an error naming the manifest.
        let denied = |_: &str| crate::k8s::parse_http(b"HTTP/1.1 403 Forbidden\r\n\r\n{}");
        let e = discover(&denied, &ns, &mut Objects::default()).unwrap_err();
        assert!(format!("{e:#}").contains("pq-doctor-mesh.yaml"));
    }

    #[test]
    fn mesh_manifest_is_read_only_and_namespaced() {
        let m: String = include_str!("../deploy/k8s/pq-doctor-mesh.yaml")
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        // Bound per namespace, never cluster-wide; list only.
        assert!(!m.contains("ClusterRoleBinding"));
        assert!(m.contains("kind: RoleBinding"));
        assert_eq!(m.matches("verbs: [\"list\"]").count(), 2);
        assert!(!m.contains("\"get\"") && !m.contains("watch") && !m.contains("secrets"));
        for ns in NAMESPACES {
            assert!(m.contains(&format!("namespace: {ns}")), "{ns}");
        }
        // The default ClusterRole stays as it was.
        let base = include_str!("../deploy/k8s/pq-doctor.yaml");
        assert!(!base.contains("deployments"));
    }

    #[test]
    fn remedies_cite_sources() {
        for check in ["mesh-istio", "mesh-linkerd", "mesh-consul"] {
            let f = Finding::new("x", Status::NotPq, "y").with_check(check);
            let r = remedy(&f).unwrap();
            assert!(
                r.steps.iter().any(|s| s.text.contains("https://")),
                "{check}"
            );
        }
        assert!(remedy(&Finding::new("x", Status::NotPq, "y").with_check("mesh")).is_none());
    }
}
