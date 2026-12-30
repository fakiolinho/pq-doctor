//! `--plan`: say what a command would read, run and connect to, and which
//! privileges it would use, without doing any of it. Change-control
//! reviewers approve from this output, so the lists come from the same
//! constants the checks use wherever there is one (local ports, outbound
//! clients, config paths, the trace URL, the Kubernetes secrets directory).

use std::path::Path;

use serde::Serialize;

use crate::privs::Need;
use crate::target::{Kind, Target};
use crate::tls::StartTls;

#[derive(Debug, Default, Serialize)]
pub struct Plan {
    pub command: String,
    /// Files and directories read.
    pub reads: Vec<String>,
    /// Local commands run.
    pub runs: Vec<String>,
    /// Connections to this machine only.
    pub local_connections: Vec<String>,
    /// Connections to other hosts: `host:port/proto`, and why.
    pub outbound: Vec<String>,
    /// Ports pq-doctor listens on: none, except `trace-server`'s.
    pub inbound: Vec<String>,
    /// The network policy in force: default or air-gapped (and by what),
    /// and the trace URL.
    pub network: Vec<String>,
    /// What it writes.
    pub writes: Vec<String>,
    /// Privileges needed, and what more privileges would add.
    pub privileges: Vec<String>,
}

/// The global flags a plan depends on.
pub struct Ctx<'a> {
    pub online: bool,
    /// This process's own privileges: root, and (Linux) each capability.
    pub root: bool,
    pub has_cap: &'a dyn Fn(Need) -> bool,
    pub https_port: u16,
    pub ssh_port: u16,
    pub config_root: &'a Path,
    pub domains: &'a [String],
    /// `-o/--output`, and the output format's name (table, json, html, cbom).
    pub output: Option<&'a Path>,
    pub format: &'a str,
    /// The network policy: air-gap, the trace URL.
    pub gate: &'a crate::net::Gate,
}

/// The policy lines every plan carries.
fn network(ctx: &Ctx) -> Vec<String> {
    let g = ctx.gate;
    let mut v = vec![match &g.airgap {
        Some(src) => format!(
            "air-gapped by {src}: nothing but this machine (loopback and its own addresses) is contacted and no name is looked up; a command whose targets are elsewhere stops with an error before any connection"
        ),
        None if ctx.online => s("default, with --online: this machine, the targets you name, and the third parties below"),
        None => s("default: this machine and the targets you name; third parties only with --online"),
    }];
    v.push(format!(
        "trace URL for the outbound checks: {}{}",
        g.trace.url,
        if g.outbound_allowed() {
            ""
        } else if g.airgap.is_some() {
            " (not used: elsewhere, refused air-gapped)"
        } else {
            " (not used without --online)"
        }
    ));
    v
}

/// Under air-gap, a connection to `host` would be refused.
fn refused(ctx: &Ctx, host: &str) -> bool {
    ctx.gate.airgap.is_some() && !crate::net::is_local(host)
}

const REFUSED: &str = "REFUSED (air-gapped): ";

const NO_INBOUND: &str = "none: pq-doctor opens no listening port (only `trace-server` listens)";
/// Where the results go: stdout, or the `-o` file (mode 0600).
fn writes(ctx: &Ctx) -> Vec<String> {
    vec![match ctx.output {
        Some(p) => format!(
            "{} (the {} output; created or replaced, mode 0600 on unix)",
            p.display(),
            ctx.format
        ),
        None => format!("nothing: the {} output goes to stdout", ctx.format),
    }]
}
/// A report (JSON, HTML, Markdown, SARIF) names the machine it ran on:
/// what that reads, all of it local.
pub fn add_identity(p: &mut Plan) {
    p.reads.push(format!(
        "this machine's identity for the report: hostname ($HOSTNAME, /etc/hostname or `hostname`), OS name and version (/etc/os-release, sw_vers or the Windows registry), and the machine id from {} (hashed with HMAC-SHA256 before it is written; left out inside a container)",
        crate::identity::machine_id_source()
    ));
    let runs = if cfg!(target_os = "macos") {
        "hostname; /usr/bin/sw_vers -productVersion; /usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice (for the report's identity fields)"
    } else if cfg!(windows) {
        "hostname; cmd /c ver; reg query of ProductName and MachineGuid (for the report's identity fields)"
    } else {
        "hostname, if /etc/hostname is missing (for the report's identity fields)"
    };
    p.runs.push(runs.to_string());
}

fn s(x: impl Into<String>) -> String {
    x.into()
}

/// What a probe sends on a target's port.
pub fn kind_desc(k: &Kind) -> String {
    fn mode(m: &StartTls) -> &'static str {
        match m {
            StartTls::None => "TLS handshake",
            StartTls::Postgres => "PostgreSQL SSLRequest, then TLS handshake",
            StartTls::Smtp => "SMTP EHLO and STARTTLS, then TLS handshake",
            StartTls::Rdp => "RDP X.224 request, then TLS handshake",
            StartTls::Mysql => "MySQL SSLRequest, then TLS handshake",
            StartTls::Mssql => "TDS PRELOGIN, then TLS handshake",
            StartTls::Nats => "NATS INFO, then TLS handshake",
            StartTls::Ldap => "LDAP ExtendedRequest StartTLS, then TLS handshake",
        }
    }
    match k {
        Kind::Ssh => s("SSH key-exchange negotiation"),
        Kind::Ike => s("IKEv2 IKE_SA_INIT only (no IKE_AUTH, no SA; up to 4 requests, each sent at most twice)"),
        Kind::Quic => s("QUIC Initial with a TLS 1.3 ClientHello, then decrypt the ServerHello (PQ-only and mixed attempts)"),
        Kind::Tls(m) => s(mode(m)),
        Kind::MaybeTls(name) => format!("{name}: TLS handshake if the port offers it"),
        Kind::Service(name, m) => format!("{name}: {}", mode(m)),
    }
}

fn is_ip(host: &str) -> bool {
    host.trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok()
}

/// One line per target, plus a DNS line for the names among them.
fn target_lines(ctx: &Ctx, targets: &[Target], what: &str) -> Vec<String> {
    let mut v: Vec<String> = targets
        .iter()
        .map(|t| {
            format!(
                "{}{}:{}/{}: {}{}",
                if refused(ctx, &t.host) { REFUSED } else { "" },
                t.host,
                t.port,
                if matches!(t.kind, Kind::Ike | Kind::Quic) {
                    "udp"
                } else {
                    "tcp"
                },
                match (&t.kind, t.port) {
                    (Kind::Tls(StartTls::None), 443) => format!(
                        "{}, then one HEAD / for appliance headers",
                        kind_desc(&t.kind)
                    ),
                    _ => kind_desc(&t.kind),
                },
                if what.is_empty() {
                    String::new()
                } else {
                    format!(" ({what})")
                }
            )
        })
        .collect();
    v.extend(dns_line(ctx, targets.iter().map(|t| t.host.as_str())));
    v
}

fn dns_line<'a>(ctx: &Ctx, hosts: impl Iterator<Item = &'a str>) -> Option<String> {
    if ctx.gate.airgap.is_some() {
        return None;
    }
    let mut names: Vec<&str> = hosts.filter(|h| !is_ip(h)).collect();
    names.sort();
    names.dedup();
    (!names.is_empty()).then(|| {
        format!(
            "DNS lookups through the system resolver (53/udp and 53/tcp to its name servers) for: {}",
            names.join(", ")
        )
    })
}

fn priv_lines(needs: &[(Need, &str)], ctx: &Ctx) -> Vec<String> {
    let mut v = vec![s("none required: runs as an ordinary user")];
    for (need, what) in needs {
        let have = if ctx.root {
            " (this run is root: included)"
        } else if (ctx.has_cap)(*need) {
            " (this process has it: included)"
        } else {
            " (not this run)"
        };
        v.push(format!(
            "root, or on Linux {} ({}), adds: {what}{have}",
            need.capability(),
            need.purpose()
        ));
    }
    v
}

/// `scan`, and `heal` without `--from`.
pub fn scan(ctx: &Ctx, command: &str) -> Plan {
    let root = ctx.config_root;
    let at = |p: &str| root.join(p).display().to_string();
    let mut reads = vec![
        format!(
            "{}, {} and {} (RHEL-family crypto policy)",
            at("etc/crypto-policies/state/current"),
            at("etc/crypto-policies/config"),
            at("etc/crypto-policies/back-ends/opensslcnf.config")
        ),
        format!(
            "Apache main config and its includes, first found of: {}",
            crate::apache::config_paths()
                .map(at)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!(
            "telephony configs: {} (and its includes), {} and {}, {} and {}",
            at("etc/asterisk/pjsip.conf"),
            at("etc/freeswitch/vars.xml"),
            at("etc/freeswitch/sip_profiles/*.xml"),
            at("etc/kamailio/kamailio.cfg"),
            at("etc/kamailio/tls.cfg")
        ),
        s("Linux: /proc/net/tcp and /proc/net/tcp6 (listening sockets), and for each listening process /proc/<pid>/fd, comm, exe, maps, environ (GODEBUG, the JVM's JAVA_TOOL_OPTIONS/_JAVA_OPTIONS/JDK_JAVA_OPTIONS, and OPENSSL_CONF/OPENSSL_CONF_INCLUDE), cmdline (the JVM's -D TLS overrides, @argfiles and classpath) and cwd (for relative files it names) and its binary and TLS libraries (at most 128 MiB each)"),
        s("binaries of Go CLIs on PATH (build info only), installed runtime directories (Homebrew, version managers, Java runtimes bundled under /opt, /usr/share, /usr/local and package-manager paths; each JDK's release and conf/security/java.security or lib/security/java.security, each openssl binary's config and includes), the first bytes of the HTTPie script"),
        s("~/.ssh/*.pub (public keys only; private keys are never opened); $NVM_DIR or ~/.nvm/nvm.sh (exists or not)"),
        s("macOS: browser and VPN app bundles under /Applications"),
        format!(
            "VPN configs: {} and {} (strongSwan; also under etc/strongswan/ and usr/local/etc/), {} and {} (strongSwan or Libreswan), {} (wg-quick, also Homebrew's etc/wireguard: [Peer] and PresharedKey present or not; key values are never kept)",
            at("etc/swanctl/swanctl.conf"),
            at("etc/swanctl/conf.d/*.conf"),
            at("etc/ipsec.conf"),
            at("etc/ipsec.d/*.conf"),
            at("etc/wireguard/*.conf")
        ),
    ];
    if ctx.online {
        reads.push(s(
            "~/.config/gh/hosts.yml (the hosts gh is logged in to; no tokens are used)",
        ));
    }
    let runs = vec![
        s("openssl version; openssl s_client -groups X25519MLKEM768 -connect 127.0.0.1:9 (a closed local port: tests the group name, no handshake); the same for Homebrew's openssl if installed"),
        s("nginx -V and nginx -T; apachectl, apache2ctl, apache2 or httpd -v"),
        s("ssh -V; java -version; cloudflared --version; tailscale version"),
        s("swanctl --version; ipsec --version; wg --version and wg show all preshared-keys (root only; only whether each peer has a key is kept); rosenpass --version"),
        s("curl -V; http --version; wget --version; brew config; git --version and --exec-path; otool -L or ldd on git-remote-https"),
        format!(
            "php, node, python3/python and ruby with a snippet that prints their OpenSSL version{}",
            if ctx.gate.outbound_allowed() {
                " and fetches the trace URL"
            } else {
                " (PQD_OFFLINE=1: no request)"
            }
        ),
        s("each installed Node.js, Python, Ruby and PHP version, asked for its OpenSSL version; each Java runtime from its release file (java -version only when it has none)"),
        s("browsers' --version; /usr/bin/sw_vers (macOS)"),
        s("macOS: lsof -nP -iTCP -sTCP:LISTEN (listening processes) and ps -o pid=,args= (each JVM's command line); Windows: PowerShell Get-NetTCPConnection (listening processes), Get-CimInstance Win32_Process (each process's command line), Get-TlsEccCurve, reg query of the Schannel curve policy, cmd /c ver"),
        s("docker ps (only if the docker CLI is installed; talks to the local Docker daemon)"),
    ];
    let mut local: Vec<String> = crate::host::local_ports(ctx.https_port, ctx.ssh_port)
        .into_iter()
        .map(|(p, what)| {
            if p == 443 {
                format!("127.0.0.1:{p}/tcp ({what}): a handshake and one HEAD / for appliance headers if the port is open")
            } else {
                format!("127.0.0.1:{p}/tcp ({what}): a handshake only if the port is open")
            }
        })
        .collect();
    local.push(s(
        "127.0.0.1:9/tcp: the openssl group test (expects a refused connection)",
    ));
    let trace = &ctx.gate.trace;
    let trace_line = format!(
        "{}/tcp: one HTTPS GET of {} per installed client ({})",
        trace.endpoint(),
        trace.url,
        crate::host::OUTBOUND_CLIENTS.join(", ")
    );
    let mut outbound = Vec::new();
    if ctx.gate.outbound_allowed() && crate::net::is_local(&trace.host) {
        local.push(trace_line);
    } else if ctx.gate.outbound_allowed() {
        outbound.push(trace_line);
    }
    if ctx.online {
        outbound.push(s(
            "api.github.com:443/tcp, or the GitHub Enterprise hosts in ~/.config/gh/hosts.yml: a TLS handshake only (no HTTP request, no credentials), if gh is installed",
        ));
        outbound.push(format!(
            "DNS lookups through the system resolver (53/udp and 53/tcp) for {}the gh hosts",
            if is_ip(&trace.host) {
                String::new()
            } else {
                format!("{} and ", trace.host)
            }
        ));
    } else if ctx.domains.is_empty() || ctx.gate.airgap.is_some() {
        outbound.push(match &ctx.gate.airgap {
            Some(_) => s("none (air-gapped: outbound rows are inferred from library versions unless the trace URL is on this machine)"),
            None => s("none (offline by default; outbound rows are inferred from library versions; --online tests them)"),
        });
    }
    if !ctx.domains.is_empty() {
        for d in ctx.domains {
            let r = if refused(ctx, d) { REFUSED } else { "" };
            outbound.push(format!(
                "{r}{d}:443/tcp: TLS handshake (--domain, the outside view)"
            ));
            outbound.push(format!(
                "{r}{d}:22/tcp: SSH key-exchange negotiation (--domain)"
            ));
        }
        outbound.extend(dns_line(ctx, ctx.domains.iter().map(String::as_str)));
    }
    Plan {
        command: s(command),
        reads,
        runs,
        local_connections: local,
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: priv_lines(
            &[
                (
                    Need::Config,
                    "configs only root can read (nginx -T, Apache, Asterisk, FreeSWITCH, Kamailio, strongSwan, Libreswan, WireGuard)",
                ),
                (
                    Need::Processes,
                    "which process owns each listening port, and its binary (other users' processes)",
                ),
            ],
            ctx,
        ),
    }
}

/// `probe`.
pub fn probe(ctx: &Ctx, files: &[&Path], targets: &[Target], bad: &[String]) -> Plan {
    let mut reads: Vec<String> = files
        .iter()
        .map(|f| format!("{} (the target list)", f.display()))
        .collect();
    if reads.is_empty() {
        reads.push(s("nothing"));
    }
    let mut outbound = target_lines(ctx, targets, "");
    for b in bad {
        outbound.push(format!("{b}: not contacted (not a valid target)"));
    }
    if outbound.is_empty() {
        outbound.push(s("none"));
    }
    Plan {
        command: s("probe"),
        reads,
        runs: vec![s("nothing")],
        local_connections: vec![s("none, unless a target is this machine")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: priv_lines(&[], ctx),
    }
}

/// `signatures`: the same endpoints as `probe`, without the appliance
/// `HEAD /` request.
pub fn signatures(ctx: &Ctx, files: &[&Path], targets: &[Target], bad: &[String]) -> Plan {
    let mut p = probe(ctx, files, targets, bad);
    p.command = s("signatures");
    p.outbound = p
        .outbound
        .into_iter()
        .map(|l| l.replace(", then one HEAD / for appliance headers", ""))
        .collect();
    p
}

/// `k8s`. `discovered` is set when Services/Ingresses come from files, so
/// the exact targets are known.
pub fn k8s(
    ctx: &Ctx,
    files: &[&Path],
    discovered: Option<&[Target]>,
    no_ingresses: bool,
    all_ports: bool,
) -> Plan {
    let mut reads: Vec<String> = files
        .iter()
        .map(|f| format!("{} (kubectl JSON)", f.display()))
        .collect();
    let mut outbound = Vec::new();
    let mut runs = vec![s("nothing")];
    match discovered {
        Some(t) => {
            runs = vec![s(
                "kubectl config current-context, if kubectl is installed (reads the local kubeconfig, no network): the context names the cluster in the report's asset; not with --asset or the table",
            )];
            outbound.extend(target_lines(ctx, t, ""));
            if outbound.is_empty() {
                outbound.push(s("none: no targets in the files"));
            }
        }
        None => {
            reads.push(format!(
                "{}/token and {}/ca.crt (the pod's service account)",
                crate::k8s::SA_DIR,
                crate::k8s::SA_DIR
            ));
            let api = match (
                std::env::var("KUBERNETES_SERVICE_HOST"),
                std::env::var("KUBERNETES_SERVICE_PORT"),
            ) {
                (Ok(h), p) => format!(
                    "{}{h}:{}/tcp",
                    if refused(ctx, &h) { REFUSED } else { "" },
                    p.unwrap_or_else(|_| "443".into())
                ),
                _ => s("$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT/tcp (unset here: not in a pod)"),
            };
            outbound.push(format!(
                "{api}: the Kubernetes API, HTTPS (certificate verified against the cluster CA): GET /api/v1/services{}; GET /api/v1/namespaces/kube-system, whose UID names the cluster in the report's asset (not with --asset or the table)",
                if no_ingresses {
                    ""
                } else {
                    ", /apis/networking.k8s.io/v1/ingresses, /apis/gateway.networking.k8s.io/v1 (gateways, httproutes, grpcroutes, tlsroutes; skipped quietly when the Gateway API CRDs are absent) and, on OpenShift, /apis/route.openshift.io/v1/routes"
                }
            ));
            outbound.push(format!(
                "{}<service>.<namespace>.svc:<port>/tcp for each Service port that {} (and ExternalName targets): a TLS handshake or SSH key exchange",
                if ctx.gate.airgap.is_some() { REFUSED } else { "" },
                if all_ports {
                    "is TCP (--all-ports)"
                } else {
                    "looks like TLS, SSH or a database"
                }
            ));
            if !no_ingresses {
                outbound.push(format!(
                    "{}<ingress TLS host>:443/tcp for each host under an Ingress's spec.tls, each Gateway API HTTPS/TLS/GRPC listener hostname/port (and attached route hostnames, or the Gateway's addresses), and each OpenShift Route host with TLS: a TLS handshake",
                    if ctx.gate.airgap.is_some() { REFUSED } else { "" }
                ));
            }
            if ctx.gate.airgap.is_none() {
                outbound.push(s(
                    "DNS lookups through the pod's resolver (cluster DNS, 53/udp and 53/tcp) for those names",
                ));
            }
        }
    }
    if reads.is_empty() {
        reads.push(s("nothing"));
    }
    let mut privileges = vec![s(
        "no root and no Linux capabilities (the manifest drops ALL and runs as UID 65532)",
    )];
    if discovered.is_none() {
        privileges.push(s(
            "RBAC: list services, networking.k8s.io ingresses and gateway.networking.k8s.io gateways/httproutes/grpcroutes/tlsroutes, cluster-wide (read-only; the Gateway API rule is harmless when the CRDs are absent); get on namespace kube-system, for a stable cluster identity (without it the asset is the API server address); on OpenShift also list route.openshift.io routes (deploy/k8s/pq-doctor-openshift.yaml; without it Routes are skipped with a note)",
        ));
        privileges.push(s(
            "or namespace-scoped (deploy/k8s/pq-doctor-namespaced.yaml, a Role): when the cluster-wide list is refused (403), the same lists in the pod's namespace (or each --namespace) only, and the asset is the API server address",
        ));
    }
    Plan {
        command: s("k8s"),
        reads,
        runs,
        local_connections: vec![s("none")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges,
    }
}

/// `cluster` (`kubectl pq-doctor`): what it creates in the cluster, what
/// runs there, and what it contacts from here. `api`: the context's API
/// server, if the kubeconfig has one.
pub fn cluster(
    ctx: &Ctx,
    o: &crate::cluster::Options,
    api: Option<(String, u16)>,
    job_args: &[String],
) -> Plan {
    let ns = &o.namespace;
    let api_line = match &api {
        Some((h, p)) => format!(
            "{}{h}:{p}/tcp: the Kubernetes API of the kubeconfig context ({}), through kubectl with your credentials",
            if refused(ctx, h) { REFUSED } else { "" },
            o.context.as_deref().unwrap_or("current context")
        ),
        None => format!(
            "the Kubernetes API server of the kubeconfig context ({}), through kubectl with your credentials; refused air-gapped unless it is on this machine",
            o.context.as_deref().unwrap_or("current context")
        ),
    };
    let mut outbound = vec![api_line];
    outbound.push(format!(
        "from the cluster, not from here: the Job's node pulls {} (from {}), and the Job probes Services, Ingress and Route hosts as `pq-doctor k8s` does (see `pq-doctor k8s --plan`)",
        o.image,
        registry_of(&o.image)
    ));
    Plan {
        command: s("cluster"),
        reads: vec![s(
            "the kubeconfig (kubectl's: --kubeconfig, $KUBECONFIG or ~/.kube/config)",
        )],
        runs: vec![
            o.kubectl_line("config view --minify (local, no network): the API server"),
            o.kubectl_line(&format!("get namespace {ns}")),
            o.kubectl_line(&format!(
                "apply -f - : a ServiceAccount and a Job pq-doctor-run-<id> in namespace {ns} (and the namespace, if it doesn't exist), a ClusterRole and ClusterRoleBinding pq-doctor-run-<id>, all labelled app.kubernetes.io/managed-by={}",
                crate::cluster::MANAGED_BY
            )),
            format!(
                "in the cluster: {} {} (non-root UID 65532, read-only root filesystem, no capabilities, backoffLimit 0, removed 600s after it finishes even if this run is interrupted)",
                o.image,
                job_args.join(" ")
            ),
            o.kubectl_line(&format!("get pods -n {ns} -l job-name=pq-doctor-run-<id>, every 2s, for up to {}s", o.wait.as_secs())),
            o.kubectl_line(&format!("logs -n {ns} <pod>: the Job's JSON report, shown here in the format you asked for")),
            if o.keep {
                s("nothing is removed (--keep)")
            } else {
                o.kubectl_line(
                    "delete: the Job, ServiceAccount, ClusterRole, ClusterRoleBinding (and the namespace, if this run created it). `pq-doctor cluster --cleanup` removes what an interrupted run left",
                )
            },
        ],
        local_connections: vec![s("none (kubectl makes the connections)")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: vec![
            s("here: no root; kubectl with your kubeconfig user"),
            format!("your kubectl user must be able to create and delete: a ServiceAccount and a Job in {ns} (and the namespace, if it doesn't exist), a ClusterRole and a ClusterRoleBinding"),
            s("the run's ClusterRole: list services, list networking.k8s.io ingresses, list route.openshift.io routes, get namespace kube-system: read-only"),
        ],
    }
}

/// The registry host an image reference pulls from.
pub fn registry_of(image: &str) -> String {
    let first = image.split('/').next().unwrap_or("");
    if image.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost") {
        first.to_string()
    } else {
        s("registry-1.docker.io")
    }
}

/// How each engine's CLI reaches its containers, for the plan.
fn engine_socket(engine: crate::docker::Engine) -> String {
    use crate::docker::Engine;
    s(match engine {
        Engine::Docker => "the Docker daemon, through the docker CLI (its socket, e.g. /var/run/docker.sock, or DOCKER_HOST)",
        Engine::Podman => "Podman, through the podman CLI (rootless: the user's own containers and storage; CONTAINER_HOST for a remote service)",
        Engine::Nerdctl => "containerd, through the nerdctl CLI (its socket, e.g. /run/containerd/containerd.sock, or CONTAINERD_ADDRESS)",
        Engine::Incus => "Incus, through the incus CLI (its socket, or the default remote's HTTPS API)",
    })
}

fn engine_access(engine: crate::docker::Engine) -> String {
    use crate::docker::Engine;
    s(match engine {
        Engine::Docker => "access to the Docker daemon (the docker group or root), which is root-equivalent on this host",
        Engine::Podman => "rootless Podman: the user's own containers, no root; rootful Podman: root",
        Engine::Nerdctl => "access to the containerd socket (root, or rootless containerd for the user's own containers)",
        Engine::Incus => "access to Incus (the incus-admin group or root), which is root-equivalent on this host",
    })
}

/// `docker` (any engine).
pub fn docker(
    ctx: &Ctx,
    engine: crate::docker::Engine,
    containers: &[String],
    image: &str,
    binary: Option<&Path>,
) -> Plan {
    use crate::docker::Engine;
    let cli = engine.cli();
    let which = if containers.is_empty() {
        if engine == Engine::Incus {
            s("every running Incus container (incus list; virtual machines are left out)")
        } else {
            format!("every running container ({cli} ps)")
        }
    } else {
        containers.join(", ")
    };
    let mut reads = vec![];
    if let Some(b) = binary {
        reads.push(format!("{} (copied into each container)", b.display()));
    }
    reads.push(s("inside each container: what `scan` reads there"));
    let airgap_env = ctx.gate.airgap.is_some();
    let mode = if ctx.online { "--online" } else { "--offline" };
    let mut runs = vec![];
    if engine == Engine::Incus {
        runs.push(s("incus remote get-default (air-gapped: and incus remote list), incus list --format json"));
        runs.push(format!(
            "for {which}: incus file push --mode 0755 <binary> <container>/tmp/.pq-doctor, incus exec <container> {}--user 0 -- /tmp/.pq-doctor --json {mode} (the scan, as the container's root user), incus exec to delete it",
            if airgap_env { "--env PQ_DOCTOR_NETWORK=off " } else { "" },
        ));
        if binary.is_none() {
            runs.push(s("nothing more: Incus needs --binary (a static Linux pq-doctor); without it each container gets an unknown row"));
        }
    } else {
        runs.push(format!("{cli} ps, {cli} inspect, {cli} image inspect"));
        if binary.is_none() {
            runs.push(if ctx.online {
                format!("{cli} pull --platform linux/<arch> {image}; {cli} create, {cli} cp (the binary out), {cli} rm")
            } else {
                format!("{cli} create --pull never {image} (no pull: the image must be present locally), {cli} cp (the binary out), {cli} rm")
            });
        }
        runs.push(format!(
            "for {which}: {cli} cp pq-doctor to /tmp/.pq-doctor, {cli} exec -u 0 {}/tmp/.pq-doctor --json {mode} (the scan, as the container's root user), {cli} exec -u 0 to delete it",
            if airgap_env { "-e PQ_DOCTOR_NETWORK=off " } else { "" },
        ));
    }
    let pulls = ctx.online && binary.is_none() && engine != Engine::Incus;
    let mut outbound = vec![];
    if pulls {
        outbound.push(format!(
            "{}:443/tcp: the {} pulls {image} (HTTPS)",
            registry_of(image),
            match engine {
                Engine::Docker => "Docker daemon",
                Engine::Podman => "podman CLI",
                _ => "nerdctl CLI",
            }
        ));
    }
    if ctx.online {
        outbound.push(format!(
            "{}/tcp from inside each container: one HTTPS GET of {} per installed client",
            ctx.gate.trace.endpoint(),
            ctx.gate.trace.url
        ));
    } else {
        outbound.push(s(
            "none (offline by default: no image pull, no outbound checks inside containers)",
        ));
    }
    Plan {
        command: if engine == Engine::Docker {
            s("docker")
        } else {
            format!("docker --engine {cli}")
        },
        reads,
        runs,
        local_connections: vec![
            engine_socket(engine),
            s("inside each container: the container's own local ports, as `scan` does"),
        ],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: {
            let mut w = writes(ctx);
            if binary.is_none() && engine != Engine::Incus {
                w.push(s(
                    "a temporary directory for the extracted binary (deleted at the end)",
                ));
            }
            w.push(s(
                "/tmp/.pq-doctor inside each container (deleted after its audit)",
            ));
            w
        },
        privileges: vec![
            engine_access(engine),
            s("inside containers: runs as the container's root user, read-only"),
        ],
    }
}

fn json_reads(files: &[&Path], what: &str) -> Vec<String> {
    files
        .iter()
        .map(|f| format!("{} ({what})", f.display()))
        .collect()
}

/// `swarm`. `discovered`: the targets, when services come from a file.
pub fn swarm(
    ctx: &Ctx,
    file: Option<&Path>,
    discovered: Option<&[Target]>,
    swarm_host: Option<&str>,
    all_ports: bool,
) -> Plan {
    let mut reads = json_reads(file.as_slice(), "docker service inspect JSON");
    let mut runs = vec![];
    let mut local = vec![];
    let mut outbound = vec![];
    match discovered {
        Some(t) => {
            outbound.extend(target_lines(ctx, t, ""));
            if outbound.is_empty() {
                outbound.push(s("none: no published TLS-looking ports in the file"));
            }
        }
        None => {
            runs.push(s(
                "docker info --format '{{json .Swarm}}', docker service ls --quiet, docker service inspect <services> (read-only; on a manager node)",
            ));
            local.push(s("the Docker daemon, through the docker CLI (its socket, or DOCKER_HOST: a remote daemon on another machine is refused air-gapped)"));
            let host = swarm_host
                .unwrap_or("<the remote daemon's host, else the node's advertised address>");
            outbound.push(format!(
                "{}{host}:<published port>/tcp for each service port published (ingress or host mode) that {}: a TLS handshake or SSH key exchange",
                if swarm_host.is_some_and(|h| refused(ctx, h)) { REFUSED } else { "" },
                if all_ports { "is TCP (--all-ports)" } else { "looks like TLS, SSH or a database" }
            ));
            outbound.extend(dns_line(ctx, swarm_host.into_iter()));
        }
    }
    if reads.is_empty() {
        reads.push(s("nothing"));
    }
    if runs.is_empty() {
        runs.push(s("nothing"));
    }
    if local.is_empty() {
        local.push(s("none, unless --swarm-host is this machine"));
    }
    Plan {
        command: s("swarm"),
        reads,
        runs,
        local_connections: local,
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: vec![if discovered.is_some() {
            s("none")
        } else {
            s("access to a swarm manager's Docker daemon (the docker group or root, or DOCKER_HOST=ssh://...); read-only commands")
        }],
    }
}

/// `nomad`. `api`: NOMAD_ADDR's host and port, when the API is used.
pub fn nomad(
    ctx: &Ctx,
    files: &[&Path],
    discovered: Option<&[Target]>,
    api: Option<&crate::nomad::Addr>,
    all_ports: bool,
) -> Plan {
    let mut reads = json_reads(files, "nomad service info -json output");
    let mut outbound = vec![];
    match (discovered, api) {
        (Some(t), _) => {
            outbound.extend(target_lines(ctx, t, ""));
            if outbound.is_empty() {
                outbound.push(s("none: no targets in the files"));
            }
        }
        (None, Some(a)) => {
            reads.push(s("the environment: NOMAD_ADDR, NOMAD_TOKEN (sent as X-Nomad-Token), NOMAD_CACERT, NOMAD_CLIENT_CERT and NOMAD_CLIENT_KEY (the files they name), NOMAD_TLS_SERVER_NAME, NOMAD_NAMESPACE, NOMAD_REGION"));
            outbound.push(format!(
                "{}{}/tcp: the Nomad API, {} GET /v1/services?namespace=<ns or *> and GET /v1/service/<name> per service",
                if refused(ctx, &a.host) { REFUSED } else { "" },
                a.endpoint(),
                if a.https { "HTTPS (certificate verified: Mozilla roots and NOMAD_CACERT):" } else { "plain HTTP:" }
            ));
            outbound.push(format!(
                "{}<address>:<port>/tcp for each service registration that {}: a TLS handshake or SSH key exchange",
                if ctx.gate.airgap.is_some() { REFUSED } else { "" },
                if all_ports { "has a port (--all-ports)" } else { "looks like TLS, SSH or a database" }
            ));
            outbound.extend(dns_line(ctx, std::iter::once(a.host.as_str())));
        }
        (None, None) => outbound.push(s("none")),
    }
    if reads.is_empty() {
        reads.push(s("nothing"));
    }
    Plan {
        command: s("nomad"),
        reads,
        runs: vec![s("nothing")],
        local_connections: vec![s(
            "none, unless NOMAD_ADDR or a registration is this machine",
        )],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: vec![if api.is_some() && discovered.is_none() {
            s("no root; a Nomad ACL token that can read the jobs' services (namespace read-job), or none without ACLs")
        } else {
            s("none")
        }],
    }
}

/// `ecs`. `files`: saved aws CLI JSON; else the aws CLI runs.
pub fn ecs(
    ctx: &Ctx,
    files: &[&Path],
    discovered: Option<&[Target]>,
    region: Option<&str>,
    clusters: &[String],
    no_probe: bool,
) -> Plan {
    let mut reads = json_reads(files, "aws CLI JSON");
    let mut runs = vec![];
    let mut outbound = vec![];
    if files.is_empty() {
        let region =
            region.unwrap_or("<--region, AWS_REGION, AWS_DEFAULT_REGION or the CLI profile's>");
        reads.push(s("the aws CLI reads your AWS credentials and config (~/.aws, AWS_* variables); pq-doctor doesn't"));
        let gate = if ctx.gate.airgap.is_some() {
            "REFUSED (air-gapped): "
        } else if !ctx.online {
            "REFUSED (needs --online): "
        } else {
            ""
        };
        runs.push(format!(
            "{gate}aws ecs {}list-services, describe-services; aws elbv2 describe-target-groups, describe-load-balancers, describe-listeners (read-only, --region {region} --output json){}",
            if clusters.is_empty() { "list-clusters, " } else { "" },
            if clusters.is_empty() { String::new() } else { format!(" for {}", clusters.join(", ")) }
        ));
        let [ecs_host, elb_host] = crate::ecs::api_hosts(region);
        outbound.push(format!(
            "{gate}{ecs_host}:443/tcp and {elb_host}:443/tcp: the AWS APIs, HTTPS, contacted by the aws CLI with your credentials (pq-doctor's network gate can't see inside it, so this needs --online and is refused air-gapped)"
        ));
        if !no_probe {
            outbound.push(format!(
                "{}<load balancer DNS name>:<listener port>/tcp for each HTTPS or TLS listener (and TCP listeners on TLS-looking ports) of the services' load balancers: a TLS handshake",
                if ctx.gate.airgap.is_some() { REFUSED } else { "" }
            ));
        }
    } else if let Some(t) = discovered.filter(|_| !no_probe) {
        outbound.extend(target_lines(ctx, t, ""));
    }
    if outbound.is_empty() {
        outbound.push(s(
            "none: the listeners' TLS policies are judged from the files",
        ));
    }
    if reads.is_empty() {
        reads.push(s("nothing"));
    }
    if runs.is_empty() {
        runs.push(s("nothing"));
    }
    Plan {
        command: s("ecs"),
        reads,
        runs,
        local_connections: vec![s("none")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: vec![if files.is_empty() {
            s("no root; AWS credentials allowed ecs:ListClusters, ecs:ListServices, ecs:DescribeServices, elasticloadbalancing:DescribeTargetGroups, DescribeLoadBalancers, DescribeListeners (read-only)")
        } else {
            s("none")
        }],
    }
}

/// What `cloud` was told to look at.
pub struct CloudScope<'a> {
    pub regions: &'a [String],
    pub all_regions: bool,
    pub project: Option<&'a str>,
    pub subscription: Option<&'a str>,
}

/// `cloud aws|gcp|azure`. `files`: saved CLI JSON; else the CLI runs.
pub fn cloud(
    ctx: &Ctx,
    p: crate::cloud::Provider,
    files: &[&Path],
    discovered: Option<&[Target]>,
    scope: &CloudScope,
    probe: bool,
) -> Plan {
    use crate::cloud::Provider;
    let cli = p.cli();
    let mut reads = json_reads(files, &format!("{cli} CLI JSON"));
    let mut runs = vec![];
    let mut outbound = vec![];
    let mut privileges = vec![s("no root")];
    if files.is_empty() {
        let gate = if ctx.gate.airgap.is_some() {
            "REFUSED (air-gapped): "
        } else if !ctx.online {
            "REFUSED (needs --online): "
        } else {
            ""
        };
        reads.push(format!(
            "the {cli} CLI reads your credentials and config ({}); pq-doctor doesn't",
            match p {
                Provider::Aws => "~/.aws, AWS_* variables",
                Provider::Gcp => "~/.config/gcloud, CLOUDSDK_* variables",
                Provider::Azure => "~/.azure, AZURE_* variables",
            }
        ));
        let via = "contacted by the CLI with your credentials (pq-doctor's network gate can't see inside it, so this needs --online and is refused air-gapped)";
        match p {
            Provider::Aws => {
                let home = scope.regions.first().cloned().or_else(|| {
                    std::env::var("AWS_REGION")
                        .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                        .ok()
                });
                let regions: Vec<String> = if scope.all_regions {
                    vec![s("<every enabled region>")]
                } else if scope.regions.is_empty() {
                    vec![home.clone().unwrap_or_else(|| {
                        s("<AWS_REGION, AWS_DEFAULT_REGION or the CLI profile's>")
                    })]
                } else {
                    scope.regions.to_vec()
                };
                let home = home.unwrap_or_else(|| s("<the CLI profile's region>"));
                runs.push(format!(
                    "{gate}aws sts get-caller-identity (--region {home})"
                ));
                if scope.all_regions {
                    runs.push(format!("{gate}aws ec2 describe-regions (--region {home})"));
                }
                runs.push(format!("{gate}aws cloudfront list-distributions"));
                runs.push(format!(
                    "{gate}in {}: aws elbv2 describe-load-balancers, describe-listeners (per ALB/NLB); aws apigateway get-domain-names; aws acm list-certificates --includes {}; aws rds describe-db-instances, describe-db-clusters; aws dynamodb list-tables and per table describe-table; aws redshift describe-clusters; aws elasticache describe-replication-groups; aws opensearch list-domain-names and per domain describe-domains; aws ecr describe-repositories; aws efs describe-file-systems; aws ec2 describe-volumes, describe-snapshots --owner-ids self; aws ec2 get-ebs-encryption-by-default; aws sqs list-queues and per queue get-queue-attributes; aws sns list-topics and per topic get-topic-attributes; aws kms list-keys and per key describe-key and get-key-rotation-status (read-only, --output json)",
                    regions.join(", "),
                    crate::cloud::aws::ACM_KEY_TYPES
                ));
                runs.push(format!(
                    "{gate}aws s3api list-buckets and per bucket aws s3api get-bucket-encryption (read-only, --output json)"
                ));
                outbound.push(format!(
                    "{gate}{}:443/tcp: the AWS APIs, HTTPS, {via}",
                    crate::cloud::aws::api_hosts(&home, &regions, scope.all_regions)
                        .join(":443/tcp, ")
                ));
                privileges.push(s("AWS credentials allowed (read-only): sts:GetCallerIdentity, ec2:DescribeRegions (--all-regions), ec2:GetEbsEncryptionByDefault, ec2:DescribeVolumes, elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeListeners, cloudfront:ListDistributions, apigateway:GET on /domainnames, acm:ListCertificates, s3:ListAllMyBuckets, s3:GetEncryptionConfiguration, rds:DescribeDBInstances, rds:DescribeDBClusters, dynamodb:ListTables, dynamodb:DescribeTable, redshift:DescribeClusters, elasticache:DescribeReplicationGroups, es:ListDomainNames, es:DescribeDomains, ecr:DescribeRepositories, ec2:DescribeSnapshots, elasticfilesystem:DescribeFileSystems, sqs:ListQueues, sqs:GetQueueAttributes, sns:ListTopics, sns:GetTopicAttributes, kms:ListKeys, kms:DescribeKey, kms:GetKeyRotationStatus"));
            }
            Provider::Gcp => {
                let project = scope.project.unwrap_or("<gcloud config get-value project>");
                runs.push(s("gcloud config get-value project (local, no network), unless --project is given"));
                for l in crate::cloud::gcp::LISTS {
                    runs.push(format!(
                        "{gate}gcloud {} --project={project} --format=json",
                        l.join(" ")
                    ));
                }
                runs.push(format!(
                    "{gate}gcloud kms locations list --project={project} --format=json"
                ));
                runs.push(format!(
                    "{gate}gcloud kms keyrings list --location=<location> --project={project} --format=json"
                ));
                runs.push(format!(
                    "{gate}gcloud kms keys list --location=<location> --keyring=<keyring> --project={project} --format=json"
                ));
                outbound.push(format!(
                    "{gate}{}:443/tcp: the Google Cloud APIs, HTTPS, {via} (gcloud may also refresh its token at oauth2.googleapis.com)",
                    crate::cloud::gcp::API_HOSTS.join(":443/tcp, ")
                ));
                privileges.push(s("Google Cloud roles (read-only): roles/compute.viewer, roles/certificatemanager.viewer, roles/storage.objectViewer/bucket viewer, roles/cloudsql.viewer, roles/cloudkms.viewer, roles/bigquery.metadataViewer, roles/spanner.viewer, roles/file.viewer, roles/bigtable.viewer, roles/datastore.viewer and roles/alloydb.viewer (or the list permissions in the cloud guide)"));
            }
            Provider::Azure => {
                let sub = scope
                    .subscription
                    .map(|x| format!(" --subscription {x}"))
                    .unwrap_or_default();
                runs.push(format!("{gate}az account show{sub}"));
                runs.push(format!(
                    "{gate}az network application-gateway list; az afd profile list, and per Front Door profile az afd endpoint list, az afd custom-domain list; az webapp list; az storage account list; az disk list; az cosmosdb list; az acr list; az redis list; az servicebus namespace list; az postgres flexible-server list; az mysql flexible-server list; az keyvault list; az sql server list (read-only, -o json){sub}"
                ));
                runs.push(format!(
                    "{gate}per vault: az keyvault certificate list, az keyvault certificate show, az keyvault key list, az keyvault key show, az keyvault key rotation-policy show (metadata and policy; never secrets or private keys); per SQL server: az sql db list and per user database az sql db tde show (metadata only)"
                ));
                outbound.push(format!(
                    "{gate}{}:443/tcp and <vault>.vault.azure.net:443/tcp per Key Vault: the Azure APIs, HTTPS, {via} (az may also refresh its token at login.microsoftonline.com)",
                    crate::cloud::azure::ARM_HOST
                ));
                privileges.push(s("Azure: the Reader role on the subscription (including storage accounts, managed disks, SQL servers/databases/TDE metadata, Cosmos DB accounts, container registries, Redis caches, Service Bus namespaces and PostgreSQL/MySQL flexible servers); for Key Vault certificates and keys, Key Vault Reader (RBAC vaults) or list/get on certificates/keys (access-policy vaults)"));
            }
        }
        if probe {
            outbound.push(format!(
                "{}<each public endpoint found>:<port>/tcp (load balancer DNS names and IPs, CloudFront, API, Front Door and App Service host names): a TLS handshake",
                if ctx.gate.airgap.is_some() { REFUSED } else { "" }
            ));
        }
    } else {
        privileges = vec![s("none")];
        if let Some(t) = discovered {
            outbound.extend(target_lines(ctx, t, ""));
        }
    }
    if outbound.is_empty() {
        outbound.push(s("none: the TLS settings are judged from the files"));
    }
    if reads.is_empty() {
        reads.push(s("nothing"));
    }
    if runs.is_empty() {
        runs.push(s("nothing"));
    }
    Plan {
        command: format!("cloud {}", p.word()),
        reads,
        runs,
        local_connections: vec![s("none")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges,
    }
}

/// `mesh`.
pub fn mesh(ctx: &Ctx, files: &[&Path], namespaces: &[String]) -> Plan {
    let mut reads = json_reads(files, "kubectl or consul JSON");
    let mut runs = vec![s("nothing")];
    let mut outbound = vec![];
    let mut privileges = vec![s("no root and no Linux capabilities")];
    if files.is_empty() {
        reads.push(format!(
            "{}/token and {}/ca.crt (the pod's service account)",
            crate::k8s::SA_DIR,
            crate::k8s::SA_DIR
        ));
        let api = match (
            std::env::var("KUBERNETES_SERVICE_HOST"),
            std::env::var("KUBERNETES_SERVICE_PORT"),
        ) {
            (Ok(h), p) => format!(
                "{}{h}:{}/tcp",
                if refused(ctx, &h) { REFUSED } else { "" },
                p.unwrap_or_else(|_| "443".into())
            ),
            _ => s(
                "$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT/tcp (unset here: not in a pod)",
            ),
        };
        outbound.push(format!(
            "{api}: the Kubernetes API, HTTPS (certificate verified against the cluster CA): in {}, GET apps/v1 deployments, daemonsets and statefulsets, and consul.hashicorp.com/v1alpha1 meshes; GET /api/v1/namespaces/kube-system (the report's asset)",
            namespaces.join(", ")
        ));
        privileges.push(s("RBAC (deploy/k8s/pq-doctor-mesh.yaml, a ClusterRole bound per namespace): list deployments, daemonsets, statefulsets and consul.hashicorp.com meshes in the mesh namespaces only. Pod templates are read in memory; only image tags and COMPLIANCE_POLICY reach the report"));
    } else {
        runs = vec![s("kubectl config current-context, if kubectl is installed (reads the local kubeconfig, no network): the report's asset; not with --asset or the table")];
        outbound.push(s("none: judged from the files"));
    }
    Plan {
        command: s("mesh"),
        reads,
        runs,
        local_connections: vec![s("none")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges,
    }
}

/// `probe` and `k8s`: how fast and how many at once.
pub fn etiquette(rate: Option<f64>, parallel: u16) -> String {
    format!(
        "pace: {}; at most {parallel} target{} probed at once (--parallel); each target takes one or two connections",
        match rate {
            Some(r) => format!("at most {r} new connections per second, spaced evenly (--rate)"),
            None => s("no rate limit (--rate sets one)"),
        },
        if parallel == 1 { "" } else { "s" }
    )
}

/// `docker --no-exec`: the containers' filesystems, streamed from the engine.
pub fn docker_no_exec(ctx: &Ctx, engine: crate::docker::Engine, containers: &[String]) -> Plan {
    let cli = engine.cli();
    let which = if containers.is_empty() {
        format!("every running container ({cli} ps)")
    } else {
        containers.join(", ")
    };
    Plan {
        command: if engine == crate::docker::Engine::Docker {
            s("docker --no-exec")
        } else {
            format!("docker --engine {cli} --no-exec")
        },
        reads: vec![format!(
            "for {which}: its filesystem as a tar stream from `{cli} export`, read in memory (os-release, package databases, TLS libraries, runtimes, Go build info); nothing is written to disk"
        )],
        runs: vec![
            format!("{cli} ps"),
            format!("{cli} export <container> for {which} (nothing runs inside the containers: no {cli} cp, no {cli} exec)"),
        ],
        local_connections: vec![engine_socket(engine)],
        outbound: vec![s("none: rows are inferred from versions, no handshakes")],
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: vec![format!(
            "{}; nothing inside the containers",
            engine_access(engine)
        )],
    }
}

/// `image`: an archive, a directory, stdin, or the local daemon's image.
pub fn image(ctx: &Ctx, src: &crate::image::Source) -> Plan {
    use crate::image::Source;
    let l = crate::image::LIMITS;
    let how = format!(
        "read as a stream in memory and never extracted: entry paths with `..` skipped, whiteouts applied; at most {} GiB decompressed, {} entries; os-release, package databases (dpkg, apk) and Java release files kept, TLS libraries and executables scanned for version strings",
        l.layers >> 30,
        l.entries
    );
    let mut p = files_only(ctx, "image", &[]);
    match src {
        Source::Stdin => p.reads = vec![format!("an image archive on stdin, {how}")],
        Source::File(f) => p.reads = vec![format!("{} (an image archive), {how}", f.display())],
        Source::Dir(d) => {
            p.reads = vec![format!(
                "{}: index.json or manifest.json and the layer files they name (nothing outside the directory), {how}",
                d.display()
            )]
        }
        Source::Daemon(r) => {
            p.reads = vec![format!("the image {r} from the Docker daemon, {how}")];
            let mut runs = vec![format!("docker image inspect {r} (is it on this machine?)")];
            if ctx.online {
                runs.push(format!("docker pull {r}, only if it isn't (--online)"));
                p.outbound = vec![format!(
                    "{}{}:443/tcp: the Docker daemon pulls {r} (HTTPS), only if it isn't on this machine",
                    if refused(ctx, &registry_of(r)) { REFUSED } else { "" },
                    registry_of(r)
                )];
            } else {
                p.outbound = vec![s(
                    "none: the image must be on this machine's Docker daemon (pq-doctor doesn't pull without --online)",
                )];
            }
            runs.push(format!(
                "docker image save {r} (its output is read as a stream, never written to disk)"
            ));
            p.runs = runs;
            p.local_connections = vec![s(
                "the Docker daemon, through the docker CLI (its socket, or DOCKER_HOST; a daemon on another machine is refused air-gapped)",
            )];
            p.privileges = vec![s(
                "access to the Docker daemon (the docker group or root); nothing in the image is run",
            )];
        }
    }
    p
}

/// Commands that only read the files they are given.
pub fn files_only(ctx: &Ctx, command: &str, files: &[&Path]) -> Plan {
    let reads = if files.is_empty() {
        vec![s("nothing")]
    } else {
        files.iter().map(|f| f.display().to_string()).collect()
    };
    Plan {
        command: s(command),
        reads,
        runs: vec![s("nothing")],
        local_connections: vec![s("none")],
        outbound: vec![s("none")],
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: priv_lines(&[], ctx),
    }
}

/// `merge`: the reports it is given, nothing else. Directories are walked
/// here only to say so; their files are not opened.
pub fn merge(ctx: &Ctx, sources: &[std::path::PathBuf]) -> Plan {
    let mut p = files_only(ctx, "merge", &[]);
    let max = crate::fleet::MAX_FILE >> 20;
    p.reads = sources
        .iter()
        .map(|f| {
            if f.as_os_str() == "-" {
                format!("stdin: one report, or NDJSON (one report per line), at most {max} MiB")
            } else if f.is_dir() {
                format!(
                    "{}: every *.json and *.ndjson file under it, recursively (links to directories not followed), at most {max} MiB each",
                    f.display()
                )
            } else {
                format!("{} (at most {max} MiB)", f.display())
            }
        })
        .collect();
    p
}

/// `verify`: the zip, read in memory. No network, nothing extracted.
pub fn verify(ctx: &Ctx, pack: &Path) -> Plan {
    let l = crate::verify::LIMITS;
    let mut p = files_only(ctx, "verify", &[]);
    p.reads = vec![format!(
        "{}: the zip's central directory, then MANIFEST.json, its signatures and each listed file, \
         decompressed in memory only (at most {} MiB per file, {} GiB in all, {} entries); nothing is extracted to disk",
        pack.display(),
        l.entry >> 20,
        l.total >> 30,
        l.entries
    )];
    p
}

/// `pcap`. `targets` is `Some` when `--probe` and `--online` are both
/// given: the servers the capture names, read from the capture itself.
pub fn pcap(ctx: &Ctx, files: &[&Path], probe: bool, targets: Option<&[(String, u16)]>) -> Plan {
    let mut p = files_only(ctx, "pcap", files);
    p.command = s(if probe { "pcap --probe" } else { "pcap" });
    if !probe {
        return p;
    }
    p.outbound = match targets {
        None if ctx.gate.airgap.is_some() => vec![s(
            "none: REFUSED (air-gapped): pcap --probe stops with an error before contacting anything",
        )],
        None => vec![s(
            "none: --probe needs --online, and stops with an error without it",
        )],
        Some([]) => vec![s(
            "none: the capture names no server whose handshake it missed",
        )],
        Some(t) => {
            let mut v: Vec<String> = t
                .iter()
                .map(|(h, port)| {
                    format!("{h}:{port}/tcp: TLS handshake (a server the capture names; no data)")
                })
                .collect();
            v.extend(dns_line(ctx, t.iter().map(|(h, _)| h.as_str())));
            v
        }
    };
    p
}

/// `http`: one named HTTPS URL; every redirect hop stays HTTPS.
pub fn http(
    ctx: &Ctx,
    url: &str,
    groups: Option<&str>,
    cacert: Option<&Path>,
    connect_timeout: u64,
    max_time: u64,
) -> Plan {
    let mut p = Plan {
        command: s("http"),
        reads: vec![s("nothing")],
        runs: vec![s("nothing")],
        local_connections: vec![],
        outbound: vec![],
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: vec![s(match (ctx.output, ctx.format) {
            (Some(path), _) => format!(
                "{} (the response body; --json writes JSON to stdout)",
                path.display()
            ),
            (None, "json") => s("the JSON result object goes to stdout"),
            (None, _) => s("the response body goes to stdout"),
        })],
        privileges: vec![s("none: no root or extra privilege is needed")],
    };
    if let Some(ca) = cacert {
        p.reads.push(format!(
            "{} (PEM trust anchors used instead of the web roots)",
            ca.display()
        ));
    }
    let group_list = groups.unwrap_or("X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024");
    match crate::http::parse_plan_url(url) {
        Ok((host, port)) => {
            let gate = if refused(ctx, &host) { REFUSED } else { "" };
            p.outbound.push(format!(
                "{gate}{}:{}/tcp: one TLS 1.3 handshake offering only post-quantum groups ({group_list}), certificate verification on, then one HTTP/1.1 request; connect timeout {connect_timeout}s, max time {max_time}s. With -L each redirect hop is contacted the same way, at most 10 hops",
                host, port
            ));
        }
        Err(e) => p.outbound.push(format!("{url}: not contacted ({e})")),
    }
    p
}

/// `trace-server`: the one command that listens.
pub fn trace_server(
    ctx: &Ctx,
    listen: &std::net::SocketAddr,
    cert: Option<&Path>,
    key: Option<&Path>,
    cert_out: Option<&Path>,
) -> Plan {
    let mut p = files_only(ctx, "trace-server", &[]);
    p.reads = match (cert, key) {
        (Some(c), Some(k)) => vec![
            format!("{} (certificate chain)", c.display()),
            format!("{} (private key)", k.display()),
        ],
        _ => vec![s(
            "nothing: a self-signed certificate is generated in memory",
        )],
    };
    p.local_connections = vec![s("none: it only answers")];
    p.inbound = vec![format!(
        "{listen}/tcp: HTTPS (TLS 1.3/1.2, X25519MLKEM768 first), GET /cdn-cgi/trace only; at most 64 connections at once; until stopped"
    )];
    p.writes = vec![match (cert, cert_out) {
        (None, Some(o)) => format!(
            "{} (the generated certificate, public; mode 0600 on unix); a line per request on stderr",
            o.display()
        ),
        (None, None) => s("the generated certificate (public) to stdout; a line per request on stderr"),
        _ => s("a line per request on stderr"),
    }];
    p
}

/// `push`: the scan (or the saved report), then one HTTPS POST to the
/// server. `token_set`: whether the token's environment variable is set
/// (its value is never shown).
pub fn push(
    ctx: &Ctx,
    file: Option<&Path>,
    url: &crate::push::Url,
    ca: Option<&Path>,
    token_set: bool,
) -> Plan {
    let mut p = match file {
        Some(f) => {
            let mut p = files_only(ctx, "push --file", &[]);
            p.reads = vec![if f == Path::new("-") {
                s("the saved JSON report on stdin (sent as it is)")
            } else {
                format!("{} (the saved JSON report, sent as it is)", f.display())
            }];
            p
        }
        None => {
            let mut p = scan(ctx, "push");
            add_identity(&mut p);
            p
        }
    };
    if let Some(ca) = ca {
        p.reads
            .push(format!("{} (CA certificates to trust, PEM)", ca.display()));
    }
    p.reads.push(format!(
        "the bearer token from ${} ({}; its value is never shown or written)",
        crate::push::TOKEN_ENV,
        if token_set {
            "set"
        } else {
            "not set: push would stop here"
        }
    ));
    let line = format!(
        "{}/tcp: one POST of the JSON report to {} over {}, with the bearer token (gzip over 64 KiB; once more after a 429)",
        url.endpoint(),
        url.path,
        if url.https {
            "HTTPS (TLS 1.3/1.2, X25519MLKEM768 first, certificate checked against the Mozilla roots and --ca)"
        } else {
            "plain HTTP (this machine only)"
        },
    );
    let refusal = match ctx.gate.refusal(&url.host, url.port, crate::net::Why::Push) {
        None => "",
        Some(_) => REFUSED,
    };
    if crate::net::is_local(&url.host) {
        p.local_connections.retain(|l| l != "none");
        p.local_connections.push(line);
    } else {
        p.outbound.retain(|l| !l.starts_with("none"));
        p.outbound.push(format!("{refusal}{line}"));
        if refusal.is_empty() {
            p.outbound
                .extend(dns_line(ctx, [url.host.as_str()].into_iter()));
        }
    }
    p.writes = vec![s(
        "nothing: one line (or, with --json, what was delivered) to stdout",
    )];
    p
}

/// `push-attestation`: one multipart upload of a signed attestation pack,
/// plus an optional detached transparency statement. Same network gate and
/// token handling as `push`.
pub fn push_attestation(
    ctx: &Ctx,
    file: &Path,
    transparency: Option<&Path>,
    url: &crate::push::Url,
    ca: Option<&Path>,
    token_set: bool,
) -> Plan {
    let mut p = files_only(ctx, "push-attestation", &[]);
    p.reads = vec![if file == Path::new("-") {
        s("the signed attestation pack on stdin (sent as it is)")
    } else {
        format!(
            "{} (the signed attestation pack, sent as it is)",
            file.display()
        )
    }];
    if let Some(t) = transparency {
        p.reads.push(if t == Path::new("-") {
            s("the detached transparency/revocation statement on stdin (sent as it is)")
        } else {
            format!(
                "{} (the detached transparency/revocation statement, sent as it is)",
                t.display()
            )
        });
    }
    if let Some(ca) = ca {
        p.reads
            .push(format!("{} (CA certificates to trust, PEM)", ca.display()));
    }
    p.reads.push(format!(
        "the bearer token from ${} ({}; its value is never shown or written)",
        crate::push::TOKEN_ENV,
        if token_set {
            "set"
        } else {
            "not set: push-attestation would stop here"
        }
    ));
    let line = format!(
        "{}/tcp: one POST of the attestation pack (multipart/form-data: pack and optional transparency) to {} over {}, with the bearer token (once more after a 429)",
        url.endpoint(),
        url.path,
        if url.https {
            "HTTPS (TLS 1.3/1.2, X25519MLKEM768 first, certificate checked against the Mozilla roots and --ca)"
        } else {
            "plain HTTP (this machine only)"
        },
    );
    let refusal = match ctx.gate.refusal(&url.host, url.port, crate::net::Why::Push) {
        None => "",
        Some(_) => REFUSED,
    };
    if crate::net::is_local(&url.host) {
        p.local_connections.retain(|l| l != "none");
        p.local_connections.push(line);
    } else {
        p.outbound.retain(|l| !l.starts_with("none"));
        p.outbound.push(format!("{refusal}{line}"));
        if refusal.is_empty() {
            p.outbound
                .extend(dns_line(ctx, [url.host.as_str()].into_iter()));
        }
    }
    p.writes = vec![s(
        "nothing: one line (or, with --json, what was delivered) to stdout",
    )];
    p
}

/// The plan as text.
pub fn render(p: &Plan) -> String {
    let mut out = format!(
        "pq-doctor --plan: what `{}` would do. Nothing was run, read or contacted.\n",
        p.command
    );
    for (title, lines) in [
        ("Reads", &p.reads),
        ("Runs", &p.runs),
        ("Connects to this machine", &p.local_connections),
        ("Connects to other hosts (egress)", &p.outbound),
        ("Accepts connections (ingress)", &p.inbound),
        ("Network policy", &p.network),
        ("Writes", &p.writes),
        ("Privileges", &p.privileges),
    ] {
        out.push_str(&format!("\n{title}\n"));
        for l in lines {
            out.push_str(&format!("  - {l}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(online: bool, domains: &'a [String]) -> Ctx<'a> {
        let gate = crate::net::Gate::new(None, online, crate::net::Trace::default()).unwrap();
        Ctx {
            gate: Box::leak(Box::new(gate)),
            online,
            root: false,
            has_cap: &|_| false,
            https_port: 443,
            ssh_port: 22,
            config_root: Path::new("/"),
            domains,
            output: None,
            format: "table",
        }
    }

    #[test]
    fn verify_reads_only_the_pack() {
        let p = verify(&ctx(true, &[]), Path::new("pack.zip"));
        assert_eq!(p.reads.len(), 1);
        assert!(p.reads[0].starts_with("pack.zip: "));
        assert!(p.reads[0].contains("nothing is extracted"));
        assert_eq!(p.outbound, vec!["none"]);
        assert_eq!(p.runs, vec!["nothing"]);
    }

    #[test]
    fn scan_is_offline_by_default() {
        let p = scan(&ctx(false, &[]), "scan");
        assert_eq!(p.outbound.len(), 1);
        assert!(p.outbound[0].starts_with("none"));
        assert!(!render(&p).contains("pq.cloudflareresearch.com:443/tcp"));
        assert!(p
            .local_connections
            .iter()
            .all(|l| l.starts_with("127.0.0.1:")));
        // The same list the audit uses.
        for (port, _) in crate::host::local_ports(443, 22) {
            assert!(p
                .local_connections
                .iter()
                .any(|l| l.starts_with(&format!("127.0.0.1:{port}/tcp"))));
        }
        assert!(p.privileges[0].starts_with("none required"));
        assert_eq!(p.inbound, vec![NO_INBOUND.to_string()]);
    }

    #[test]
    fn scan_online_and_domains() {
        let p = scan(&ctx(true, &[]), "scan");
        assert!(p.outbound[0].starts_with("pq.cloudflareresearch.com:443/tcp"));
        assert!(p.outbound[0].contains(crate::net::DEFAULT_TRACE_URL));
        let d = vec!["shop.example.com".to_string()];
        let p = scan(&ctx(false, &d), "scan");
        assert!(p.outbound.iter().all(|l| !l.starts_with("none")));
        assert!(p
            .outbound
            .iter()
            .any(|l| l.starts_with("shop.example.com:443/tcp")));
        assert!(p
            .outbound
            .iter()
            .any(|l| l.starts_with("shop.example.com:22/tcp")));
        assert!(p.outbound.iter().any(|l| l.starts_with("DNS")));
    }

    #[test]
    fn probe_targets() {
        let t = vec![
            crate::target::parse_target("db.internal:5432").unwrap(),
            crate::target::parse_target("ssh://10.0.0.5").unwrap(),
        ];
        let p = probe(&ctx(false, &[]), &[], &t, &["::bad".into()]);
        assert!(p.outbound[0].starts_with("db.internal:5432/tcp: PostgreSQL SSLRequest"));
        assert!(p.outbound[1].starts_with("10.0.0.5:22/tcp: SSH"));
        assert!(p.outbound.iter().any(|l| l.ends_with("for: db.internal")));
        assert!(p.outbound.iter().any(|l| l.contains("not contacted")));
    }

    #[test]
    fn k8s_names_the_asset_reads() {
        let c = ctx(false, &[]);
        let p = k8s(&c, &[], None, false, false);
        assert!(p.outbound[0].contains("GET /api/v1/namespaces/kube-system"));
        assert!(p
            .privileges
            .iter()
            .any(|l| l.contains("get on namespace kube-system")));
        assert_eq!(p.runs, vec!["nothing"]);
        let files = [Path::new("svc.json")];
        let p = k8s(&c, &files, Some(&[]), false, false);
        assert!(p.runs[0].starts_with("kubectl config current-context"));
        assert!(!render(&p).contains("namespaces/kube-system"));
    }

    #[test]
    fn pcap_probe_and_output() {
        let c = ctx(false, &[]);
        assert!(pcap(&c, &[], true, None).outbound[0].contains("needs --online"));
        let t = vec![("api.example.com".to_string(), 443)];
        let p = pcap(&ctx(true, &[]), &[], true, Some(&t));
        assert!(p.outbound[0].starts_with("api.example.com:443/tcp"));
        assert!(p.outbound[1].starts_with("DNS"));
        assert_eq!(
            pcap(&c, &[], false, None).outbound,
            vec!["none".to_string()]
        );
        let mut c = ctx(false, &[]);
        c.output = Some(Path::new("r.html"));
        c.format = "html";
        assert!(scan(&c, "scan").writes[0]
            .starts_with("r.html (the html output; created or replaced, mode 0600"));
    }

    fn airgapped<'a>(trace: &str, domains: &'a [String]) -> Ctx<'a> {
        let gate = crate::net::Gate::new(
            Some(crate::net::AirGap::Env),
            false,
            crate::net::Trace::parse(trace).unwrap(),
        )
        .unwrap();
        let mut c = ctx(false, domains);
        c.gate = Box::leak(Box::new(gate));
        c
    }

    #[test]
    fn air_gap_shows_what_is_refused() {
        let d = vec!["shop.example.com".to_string()];
        let c = airgapped(crate::net::DEFAULT_TRACE_URL, &d);
        let p = scan(&c, "scan");
        assert!(p.network[0].starts_with("air-gapped by PQ_DOCTOR_NETWORK=off"));
        assert!(p.network[1].contains("refused air-gapped"));
        assert!(p
            .outbound
            .iter()
            .any(|l| l.starts_with("REFUSED (air-gapped): shop.example.com:443/tcp")));
        // No DNS line: names are not looked up.
        assert!(!p.outbound.iter().any(|l| l.starts_with("DNS")));
        let t = vec![
            crate::target::parse_target("db.internal:5432").unwrap(),
            crate::target::parse_target("127.0.0.1:8443").unwrap(),
        ];
        let p = probe(&c, &[], &t, &[]);
        assert!(p.outbound[0].starts_with("REFUSED (air-gapped): db.internal:5432/tcp"));
        assert!(p.outbound[1].starts_with("127.0.0.1:8443/tcp"));
        assert!(pcap(&c, &[], true, None).outbound[0].contains("REFUSED"));
        assert!(render(&p).contains("\nNetwork policy\n"));

        // A trace server on this machine: the outbound checks run, locally.
        let c = airgapped("https://127.0.0.1:8443/cdn-cgi/trace", &[]);
        let p = scan(&c, "scan");
        assert!(p.local_connections.iter().any(|l| l.starts_with(
            "127.0.0.1:8443/tcp: one HTTPS GET of https://127.0.0.1:8443/cdn-cgi/trace"
        )));
        assert!(p.outbound[0].starts_with("none (air-gapped"));
    }

    #[test]
    fn trace_server_listens_where_told() {
        let c = ctx(false, &[]);
        let p = trace_server(&c, &"127.0.0.1:8443".parse().unwrap(), None, None, None);
        assert!(p.inbound[0].starts_with("127.0.0.1:8443/tcp: HTTPS"));
        assert_eq!(p.outbound, vec!["none".to_string()]);
    }

    #[test]
    fn orchestrator_plans() {
        let c = ctx(false, &[]);
        let p = swarm(&c, None, None, Some("mgr.internal"), false);
        assert!(p.runs[0].contains("docker service inspect"));
        assert!(p.outbound[0].starts_with("mgr.internal:<published port>/tcp"));
        let t = vec![crate::target::parse_target("10.0.0.5:8443").unwrap()];
        let f = Path::new("svc.json");
        let p = swarm(&c, Some(f), Some(&t), Some("10.0.0.5"), false);
        assert_eq!(p.runs, vec!["nothing"]);
        assert!(p.outbound[0].starts_with("10.0.0.5:8443/tcp"));

        let a = crate::nomad::Addr::parse("https://nomad.internal:4646").unwrap();
        let p = nomad(&c, &[], None, Some(&a), false);
        assert!(p.outbound[0].starts_with("nomad.internal:4646/tcp: the Nomad API, HTTPS"));
        assert!(p.reads[0].contains("NOMAD_TOKEN"));

        // ECS without files runs the aws CLI: only with --online.
        let p = ecs(&c, &[], None, Some("eu-west-1"), &[], false);
        assert!(p.runs[0].starts_with("REFUSED (needs --online): aws ecs list-clusters"));
        assert!(p.outbound[0].contains("ecs.eu-west-1.amazonaws.com:443/tcp"));
        let p = ecs(
            &ctx(true, &[]),
            &[],
            None,
            Some("eu-west-1"),
            &["shop".into()],
            true,
        );
        assert!(p.runs[0].starts_with("aws ecs list-services") && p.runs[0].ends_with("for shop"));
        assert_eq!(p.outbound.len(), 1);
        let p = ecs(&c, &[f], Some(&[]), None, &[], true);
        assert!(p.outbound[0].starts_with("none"));
        let gapped = airgapped(crate::net::DEFAULT_TRACE_URL, &[]);
        assert!(
            ecs(&gapped, &[], None, Some("eu-west-1"), &[], false).runs[0]
                .starts_with("REFUSED (air-gapped)")
        );

        let ns = vec!["istio-system".to_string()];
        let p = mesh(&c, &[], &ns);
        assert!(p.outbound[0].contains("in istio-system"));
        assert!(p
            .privileges
            .iter()
            .any(|l| l.contains("pq-doctor-mesh.yaml")));
        assert!(mesh(&c, &[f], &ns).outbound[0].starts_with("none"));
    }

    #[test]
    fn registries() {
        assert_eq!(registry_of("ghcr.io/fakiolinho/pq-doctor:1"), "ghcr.io");
        assert_eq!(registry_of("localhost:5000/x"), "localhost:5000");
        assert_eq!(registry_of("library/alpine"), "registry-1.docker.io");
        assert_eq!(registry_of("alpine"), "registry-1.docker.io");
    }

    #[test]
    fn docker_offline_never_pulls() {
        use crate::docker::Engine;
        let p = docker(&ctx(false, &[]), Engine::Docker, &[], "ghcr.io/x/y:1", None);
        let text = render(&p);
        assert!(text.contains("--pull never"));
        assert!(!text.contains("docker pull"));
        assert!(p.outbound[0].starts_with("none"));
        let p = docker(&ctx(true, &[]), Engine::Docker, &[], "ghcr.io/x/y:1", None);
        assert!(p.outbound[0].starts_with("ghcr.io:443/tcp"));
    }

    #[test]
    fn other_engines_name_their_own_cli() {
        use crate::docker::Engine;
        let p = docker(&ctx(false, &[]), Engine::Podman, &[], "ghcr.io/x/y:1", None);
        let text = render(&p);
        assert!(text.contains("podman create --pull never") && text.contains("podman exec -u 0"));
        assert!(p.runs.iter().all(|r| !r.contains("docker ")), "{text}");
        assert!(p.privileges[0].contains("rootless"));
        let p = docker(&ctx(true, &[]), Engine::Incus, &[], "ghcr.io/x/y:1", None);
        let text = render(&p);
        assert!(text.contains("incus file push") && text.contains("--user 0 --"));
        assert!(text.contains("Incus needs --binary"));
        // Incus never pulls an image.
        assert!(!p.outbound[0].contains("pulls"));
        let p = docker_no_exec(&ctx(false, &[]), Engine::Nerdctl, &[]);
        assert!(render(&p).contains("nerdctl export <container>"));
    }
}
