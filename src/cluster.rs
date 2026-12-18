//! `pq-doctor cluster`, and `kubectl pq-doctor` (krew): run the `k8s`
//! audit inside the current kubectl context's cluster, from a laptop.
//!
//! A laptop can't reach ClusterIP services, so the probes have to run in
//! the cluster. For the length of the run this creates a ServiceAccount, the
//! read-only ClusterRole of `deploy/k8s/pq-doctor.yaml` (plus OpenShift
//! Routes), a binding and a Job running the image of this binary's
//! version, then reads the Job's `--json` report back and removes what it
//! created. Everything is labelled `app.kubernetes.io/managed-by=
//! pq-doctor-cluster`, so `--cleanup` can find leftovers of a run that was
//! interrupted. Every cluster change goes through `kubectl`, with the
//! user's own kubeconfig and credentials.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::net::Contact;
use crate::report::Finding;

/// The label on everything a run creates.
pub const MANAGED_BY: &str = "pq-doctor-cluster";
/// The label naming one run.
const RUN_LABEL: &str = "pq-doctor.io/run";
pub const DEFAULT_NAMESPACE: &str = "pq-doctor";

/// The image the Job runs by default: this binary's own version, so the
/// in-cluster audit is the same code.
pub fn default_image() -> String {
    format!("ghcr.io/fakiolinho/pq-doctor:{}", env!("CARGO_PKG_VERSION"))
}

/// Invoked as a kubectl plugin? kubectl runs `kubectl-pq_doctor` for
/// `kubectl pq-doctor`; krew links the binary under that name.
pub fn invoked_as_plugin(argv0: &str) -> bool {
    let name = std::path::Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let name = name.strip_suffix(".exe").unwrap_or(name);
    matches!(name, "kubectl-pq_doctor" | "kubectl-pq-doctor")
}

/// The arguments as the CLI should see them: as a plugin, `cluster` is
/// implied (`kubectl pq-doctor --profile cnsa2`).
pub fn plugin_args(args: Vec<String>) -> Vec<String> {
    match args.first() {
        Some(a0) if invoked_as_plugin(a0) => {
            let mut out = vec!["pq-doctor".to_string(), "cluster".to_string()];
            out.extend(args.into_iter().skip(1));
            out
        }
        _ => args,
    }
}

/// How to reach the cluster and what to run there.
#[derive(Debug, Clone)]
pub struct Options {
    pub context: Option<String>,
    pub kubeconfig: Option<PathBuf>,
    pub image: String,
    /// Where the ServiceAccount and the Job go. Created (and removed) when
    /// it doesn't exist.
    pub namespace: String,
    /// Leave what the run created, for debugging.
    pub keep: bool,
    /// How long to wait for the Job.
    pub wait: Duration,
}

impl Options {
    fn kubectl(&self) -> Command {
        let mut c = Command::new("kubectl");
        if let Some(k) = &self.kubeconfig {
            c.arg("--kubeconfig").arg(k);
        }
        if let Some(x) = &self.context {
            c.args(["--context", x]);
        }
        c
    }

    /// `kubectl …` as text, for --plan and errors.
    pub fn kubectl_line(&self, args: &str) -> String {
        let mut s = String::from("kubectl");
        if let Some(k) = &self.kubeconfig {
            s.push_str(&format!(" --kubeconfig {}", k.display()));
        }
        if let Some(x) = &self.context {
            s.push_str(&format!(" --context {x}"));
        }
        format!("{s} {args}")
    }

    /// Run kubectl, and return its stdout, or an error with its stderr.
    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String> {
        let mut c = self.kubectl();
        c.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = c
            .spawn()
            .context("running `kubectl` (is it installed and on PATH?)")?;
        if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
            si.write_all(data)?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "kubectl {}: {}",
                args.iter()
                    .take_while(|a| !a.starts_with('-'))
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// The API server of the context, from the local kubeconfig (no network):
/// `host` and `port`.
pub fn api_server(o: &Options) -> Result<(String, u16)> {
    let url = o.run(
        &[
            "config",
            "view",
            "--minify",
            "-o",
            "jsonpath={.clusters[0].cluster.server}",
        ],
        None,
    )?;
    parse_server(url.trim()).ok_or_else(|| {
        anyhow!(
            "no API server in the kubeconfig context ({}): is a context set?",
            o.context.as_deref().unwrap_or("current")
        )
    })
}

/// `https://host:port/path` → (`host`, port). IPv6 in brackets.
pub fn parse_server(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let default = if url.starts_with("http://") { 80 } else { 443 };
    let hostport = rest.split('/').next()?;
    if hostport.is_empty() {
        return None;
    }
    if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default,
        };
        return Some((h.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((hostport.to_string(), default)),
    }
}

/// A short id for one run, for object names (lowercase hex).
pub fn run_id() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let x = (n as u64) ^ u64::from(std::process::id()).rotate_left(32);
    format!("{:06x}", x & 0xff_ffff)
}

fn name(id: &str) -> String {
    format!("pq-doctor-run-{id}")
}

fn labels(id: &str) -> Value {
    json!({
        "app.kubernetes.io/name": "pq-doctor",
        "app.kubernetes.io/managed-by": MANAGED_BY,
        RUN_LABEL: id,
    })
}

/// The read-only rules: those of deploy/k8s/pq-doctor.yaml, plus OpenShift
/// Routes (rules for API groups the cluster doesn't have are harmless).
pub fn rules() -> Value {
    json!([
        {"apiGroups": [""], "resources": ["services"], "verbs": ["list"]},
        {"apiGroups": ["networking.k8s.io"], "resources": ["ingresses"], "verbs": ["list"]},
        {"apiGroups": ["gateway.networking.k8s.io"], "resources": ["gateways", "httproutes", "grpcroutes", "tlsroutes"], "verbs": ["list"]},
        {"apiGroups": [""], "resources": ["namespaces"], "resourceNames": ["kube-system"], "verbs": ["get"]},
        {"apiGroups": ["route.openshift.io"], "resources": ["routes"], "verbs": ["list"]},
    ])
}

/// What a run applies, as a `v1/List`. `namespace`: also create it.
pub fn manifests(
    id: &str,
    ns: &str,
    image: &str,
    args: &[String],
    namespace: bool,
    wait: Duration,
) -> Value {
    let n = name(id);
    let l = labels(id);
    let mut items = Vec::new();
    if namespace {
        items.push(json!({
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": ns, "labels": l},
        }));
    }
    items.push(json!({
        "apiVersion": "v1", "kind": "ServiceAccount",
        "metadata": {"name": n, "namespace": ns, "labels": l},
    }));
    items.push(json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": {"name": n, "labels": l},
        "rules": rules(),
    }));
    items.push(json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
        "metadata": {"name": n, "labels": l},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": n},
        "subjects": [{"kind": "ServiceAccount", "name": n, "namespace": ns}],
    }));
    items.push(json!({
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": n, "namespace": ns, "labels": l},
        "spec": {
            "backoffLimit": 0,
            // If this process dies before it cleans up, the cluster still does.
            "ttlSecondsAfterFinished": 600,
            "activeDeadlineSeconds": wait.as_secs().max(30),
            "template": {
                "metadata": {"labels": l},
                "spec": {
                    "serviceAccountName": n,
                    "restartPolicy": "Never",
                    "securityContext": {
                        "runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [{
                        "name": "pq-doctor",
                        "image": image,
                        "args": args,
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "requests": {"cpu": "10m", "memory": "16Mi"},
                            "limits": {"memory": "64Mi"},
                        },
                    }],
                },
            },
        },
    }));
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

/// What the Job printed, and how it exited.
pub struct Run {
    pub logs: String,
    pub exit: i32,
}

/// Removes what a run created when dropped, also on errors.
struct Cleanup<'a> {
    o: &'a Options,
    id: String,
    namespace_created: bool,
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        let n = name(&self.id);
        if self.o.keep {
            crate::progress::note(&format!(
                "pq-doctor: kept the run's objects (--keep). Remove them with: {}",
                self.o.kubectl_line(&format!(
                    "delete job,serviceaccount -n {} {n} && kubectl delete clusterrole,clusterrolebinding {n}",
                    self.o.namespace
                ))
            ));
            return;
        }
        let ns = self.o.namespace.as_str();
        let _ = self.o.run(
            &[
                "delete",
                "job",
                &n,
                "-n",
                ns,
                "--ignore-not-found",
                "--cascade=background",
                "--wait=false",
            ],
            None,
        );
        let _ = self.o.run(
            &[
                "delete",
                "serviceaccount",
                &n,
                "-n",
                ns,
                "--ignore-not-found",
                "--wait=false",
            ],
            None,
        );
        let _ = self.o.run(
            &[
                "delete",
                "clusterrolebinding,clusterrole",
                &n,
                "--ignore-not-found",
                "--wait=false",
            ],
            None,
        );
        if self.namespace_created {
            let _ = self.o.run(
                &[
                    "delete",
                    "namespace",
                    ns,
                    "--ignore-not-found",
                    "--wait=false",
                ],
                None,
            );
        }
    }
}

/// Container states that won't get better by waiting.
const STUCK: &[&str] = &[
    "ErrImagePull",
    "ImagePullBackOff",
    "InvalidImageName",
    "CreateContainerConfigError",
    "CreateContainerError",
];

/// Create the objects, run the Job, return its output, remove the objects.
pub fn run(o: &Options, args: &[String]) -> Result<Run> {
    let id = run_id();
    let n = name(&id);
    let ns = o.namespace.as_str();
    let exists = !o
        .run(
            &["get", "namespace", ns, "--ignore-not-found", "-o", "name"],
            None,
        )?
        .trim()
        .is_empty();
    let list = manifests(&id, ns, &o.image, args, !exists, o.wait);
    // Clean up whatever got created, even if apply fails half way.
    let _cleanup = Cleanup {
        o,
        id: id.clone(),
        namespace_created: !exists,
    };
    o.run(
        &["apply", "-f", "-"],
        Some(serde_json::to_vec(&list)?.as_slice()),
    )
    .context("creating the run's objects (your kubectl user needs to create a ServiceAccount, Job, ClusterRole and ClusterRoleBinding; see --plan)")?;

    let deadline = Instant::now() + o.wait;
    let selector = format!("job-name={n}");
    let pod = loop {
        let pods: Value = serde_json::from_str(&o.run(
            &["get", "pods", "-n", ns, "-l", &selector, "-o", "json"],
            None,
        )?)?;
        if let Some(p) = pods["items"].as_array().and_then(|a| a.first()) {
            let phase = p["status"]["phase"].as_str().unwrap_or("");
            if matches!(phase, "Succeeded" | "Failed") {
                break p.clone();
            }
            for cs in p["status"]["containerStatuses"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let reason = cs["state"]["waiting"]["reason"].as_str().unwrap_or("");
                if STUCK.contains(&reason) {
                    let msg = cs["state"]["waiting"]["message"].as_str().unwrap_or("");
                    bail!(
                        "the pq-doctor pod can't start: {reason} ({msg}). The image is {}; pass --image to use one your cluster can pull (an internal registry, for one)",
                        o.image
                    );
                }
            }
        } else {
            // No pod: the Job may have been refused (admission, quota).
            let job: Value =
                serde_json::from_str(&o.run(&["get", "job", &n, "-n", ns, "-o", "json"], None)?)?;
            for c in job["status"]["conditions"].as_array().into_iter().flatten() {
                if c["type"] == "Failed" && c["status"] == "True" {
                    bail!(
                        "the Job failed before a pod started: {}",
                        c["message"].as_str().unwrap_or("no reason given")
                    );
                }
            }
        }
        if Instant::now() > deadline {
            bail!(
                "the pq-doctor Job didn't finish within {}s; --wait gives it longer",
                o.wait.as_secs()
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    };
    let pod_name = pod["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let logs = o.run(&["logs", "-n", ns, &pod_name, "-c", "pq-doctor"], None)?;
    let exit = pod["status"]["containerStatuses"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|cs| cs["state"]["terminated"]["exitCode"].as_i64())
        .unwrap_or(-1) as i32;
    Ok(Run {
        logs,
        exit: exit.max(-1),
    })
}

/// Remove every object an earlier run left (an interrupted one): by label.
pub fn cleanup_all(o: &Options) -> Result<String> {
    let sel = format!("app.kubernetes.io/managed-by={MANAGED_BY}");
    let mut out = o.run(
        &[
            "delete",
            "job,serviceaccount",
            "-A",
            "-l",
            &sel,
            "--ignore-not-found",
            "--cascade=background",
        ],
        None,
    )?;
    out.push_str(&o.run(
        &[
            "delete",
            "clusterrolebinding,clusterrole,namespace",
            "-l",
            &sel,
            "--ignore-not-found",
            "--wait=false",
        ],
        None,
    )?);
    Ok(out)
}

/// The report the Job printed (`k8s --json`): the logs also hold its
/// stderr (progress notes, the contacted line), so take the JSON object.
pub struct Report {
    pub findings: Vec<Finding>,
    pub asset: Option<String>,
    pub contacted: Vec<Contact>,
}

pub fn parse_report(logs: &str) -> Result<Report> {
    // `kubectl logs` interleaves the pod's stderr with its stdout, a whole
    // line at a time (Rust writes stdout line by line). Every line of the
    // pretty-printed report starts with a bracket or a space; the stderr
    // lines ("Contacted: …", "pq-doctor: …") don't.
    let json: String = logs
        .lines()
        .filter(|l| l.starts_with([' ', '{', '}', '[', ']']))
        .map(|l| format!("{l}\n"))
        .collect();
    if !json.starts_with('{') {
        bail!("no JSON report in the Job's output:\n{}", tail(logs));
    }
    let v: Value = serde_json::from_str(&json)
        .with_context(|| format!("reading the Job's report:\n{}", tail(logs)))?;
    let findings: Vec<Finding> = serde_json::from_value(v["findings"].clone())
        .context("the Job's report has no findings")?;
    let contacted: Vec<Contact> =
        serde_json::from_value(v["contacted"].clone()).unwrap_or_default();
    Ok(Report {
        findings,
        asset: v["asset"].as_str().map(String::from),
        contacted,
    })
}

/// The end of the logs, for an error message.
pub fn tail(logs: &str) -> String {
    let lines: Vec<&str> = logs.lines().collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

/// The in-cluster command line: `k8s --json` and the `k8s` options given.
#[allow(clippy::too_many_arguments)]
pub fn job_args(
    namespaces: &[String],
    exclude_namespaces: &[String],
    all_ports: bool,
    no_ingresses: bool,
    parallel: u16,
    rate: Option<f64>,
    timeout: u64,
    profile: crate::profile::Profile,
) -> Vec<String> {
    let mut a = vec![
        "k8s".to_string(),
        "--json".to_string(),
        // The profile decides which handshakes the probes make (cnsa2 adds
        // the ML-KEM-1024 ones), so it has to run in the cluster too.
        "--profile".to_string(),
        profile.id().to_string(),
        "--timeout".to_string(),
        timeout.to_string(),
        "--parallel".to_string(),
        parallel.to_string(),
    ];
    for n in namespaces {
        a.extend(["--namespace".to_string(), n.clone()]);
    }
    for n in exclude_namespaces {
        a.extend(["--exclude-namespace".to_string(), n.clone()]);
    }
    if all_ports {
        a.push("--all-ports".into());
    }
    if no_ingresses {
        a.push("--no-ingresses".into());
    }
    if let Some(r) = rate {
        a.extend(["--rate".to_string(), r.to_string()]);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_names() {
        assert!(invoked_as_plugin("/home/u/.krew/bin/kubectl-pq_doctor"));
        assert!(invoked_as_plugin("kubectl-pq_doctor.exe"));
        assert!(invoked_as_plugin("kubectl-pq-doctor"));
        assert!(!invoked_as_plugin("/usr/local/bin/pq-doctor"));
        assert_eq!(
            plugin_args(vec![
                "kubectl-pq_doctor".into(),
                "--profile".into(),
                "cnsa2".into()
            ]),
            ["pq-doctor", "cluster", "--profile", "cnsa2"]
        );
        assert_eq!(
            plugin_args(vec!["pq-doctor".into(), "scan".into()]),
            ["pq-doctor", "scan"]
        );
    }

    #[test]
    fn servers() {
        assert_eq!(
            parse_server("https://127.0.0.1:52011"),
            Some(("127.0.0.1".into(), 52011))
        );
        assert_eq!(
            parse_server("https://ABCD.gr7.us-east-1.eks.amazonaws.com"),
            Some(("ABCD.gr7.us-east-1.eks.amazonaws.com".into(), 443))
        );
        assert_eq!(
            parse_server("https://[::1]:6443/prefix"),
            Some(("::1".into(), 6443))
        );
        assert_eq!(parse_server(""), None);
        assert_eq!(parse_server("unix:///x"), None);
    }

    #[test]
    fn the_manifests_are_read_only_and_labelled() {
        let args = job_args(
            &["web".into()],
            &[],
            false,
            true,
            16,
            Some(5.0),
            5,
            crate::profile::Profile::Cnsa2,
        );
        assert_eq!(
            args,
            [
                "k8s",
                "--json",
                "--profile",
                "cnsa2",
                "--timeout",
                "5",
                "--parallel",
                "16",
                "--namespace",
                "web",
                "--no-ingresses",
                "--rate",
                "5"
            ]
        );
        let m = manifests(
            "abc123",
            "pq-doctor",
            "img:1",
            &args,
            true,
            Duration::from_secs(300),
        );
        let items = m["items"].as_array().unwrap();
        let kinds: Vec<&str> = items.iter().map(|i| i["kind"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "Namespace",
                "ServiceAccount",
                "ClusterRole",
                "ClusterRoleBinding",
                "Job"
            ]
        );
        for i in items {
            assert_eq!(
                i["metadata"]["labels"]["app.kubernetes.io/managed-by"],
                MANAGED_BY
            );
        }
        // Only list and get: nothing that writes.
        for r in rules().as_array().unwrap() {
            for v in r["verbs"].as_array().unwrap() {
                assert!(matches!(v.as_str(), Some("list" | "get")), "{r}");
            }
        }
        let job = &items[4]["spec"];
        assert_eq!(job["template"]["spec"]["containers"][0]["args"][0], "k8s");
        assert_eq!(
            job["template"]["spec"]["serviceAccountName"],
            "pq-doctor-run-abc123"
        );
        assert_eq!(job["backoffLimit"], 0);
        let m = manifests(
            "abc123",
            "pq-doctor",
            "img:1",
            &args,
            false,
            Duration::from_secs(300),
        );
        assert_eq!(m["items"][0]["kind"], "ServiceAccount");
    }

    /// The rules match the published manifest's, plus Routes.
    #[test]
    fn rules_follow_the_manifest() {
        let yaml = include_str!("../deploy/k8s/pq-doctor.yaml");
        for r in [
            "services",
            "ingresses",
            "gateway.networking.k8s.io",
            "gateways",
            "httproutes",
            "grpcroutes",
            "tlsroutes",
            "kube-system",
        ] {
            assert!(yaml.contains(r), "{r}");
        }
        let ours = rules().to_string();
        assert!(ours.contains("\"services\"") && ours.contains("\"ingresses\""));
        assert!(ours.contains("gateway.networking.k8s.io") && ours.contains("httproutes"));
    }

    #[test]
    fn the_report_is_found_among_stderr_lines() {
        let logs = "pq-doctor: note\n{\n  \"asset\": \"0968d42f-42f2-477a-b053-978e6192ed27\",\n  \"findings\": [],\n  \"contacted\": [{\"host\": \"web.x.svc\", \"port\": 443, \"why\": \"k8s\"}]\n}\nContacted: web.x.svc:443 (k8s)\n";
        let r = parse_report(logs).unwrap();
        assert_eq!(
            r.asset.as_deref(),
            Some("0968d42f-42f2-477a-b053-978e6192ed27")
        );
        assert_eq!(r.contacted.len(), 1);
        assert!(parse_report("Error: boom\n").is_err());
        // A stderr line between two lines of the report.
        let mixed = "{\n  \"findings\": [],\nContacted: x:1 (k8s)\n  \"asset\": \"a\"\n}\n";
        assert_eq!(parse_report(mixed).unwrap().asset.as_deref(), Some("a"));
    }
}
