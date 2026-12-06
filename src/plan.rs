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
        }
    }
    match k {
        Kind::Ssh => s("SSH key-exchange negotiation"),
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
                "{}{}:{}/tcp: {}{}",
                if refused(ctx, &t.host) { REFUSED } else { "" },
                t.host,
                t.port,
                kind_desc(&t.kind),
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
        s("Linux: /proc/net/tcp and /proc/net/tcp6 (listening sockets), and for each listening process /proc/<pid>/fd, comm, exe, maps, environ (GODEBUG only) and its binary and TLS libraries (at most 128 MiB each)"),
        s("binaries of Go CLIs on PATH (build info only), installed runtime directories (Homebrew, version managers), the first bytes of the HTTPie script"),
        s("~/.ssh/*.pub (public keys only; private keys are never opened); $NVM_DIR or ~/.nvm/nvm.sh (exists or not)"),
        s("macOS: browser and VPN app bundles under /Applications"),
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
        s("curl -V; http --version; wget --version; brew config; git --version and --exec-path; otool -L or ldd on git-remote-https"),
        format!(
            "php, node, python3/python and ruby with a snippet that prints their OpenSSL version{}",
            if ctx.gate.outbound_allowed() {
                " and fetches the trace URL"
            } else {
                " (PQD_OFFLINE=1: no request)"
            }
        ),
        s("each installed Node.js, Python, Ruby, PHP and Java version, asked for its OpenSSL version"),
        s("browsers' --version; /usr/bin/sw_vers (macOS)"),
        s("macOS: lsof -nP -iTCP -sTCP:LISTEN (listening processes); Windows: PowerShell Get-NetTCPConnection, Get-TlsEccCurve, reg query of the Schannel curve policy, cmd /c ver"),
        s("docker ps (only if the docker CLI is installed; talks to the local Docker daemon)"),
    ];
    let mut local: Vec<String> = crate::host::local_ports(ctx.https_port, ctx.ssh_port)
        .into_iter()
        .map(|(p, what)| {
            format!("127.0.0.1:{p}/tcp ({what}): a handshake only if the port is open")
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
                    "configs only root can read (nginx -T, Apache, Asterisk, FreeSWITCH, Kamailio)",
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
                    " and /apis/networking.k8s.io/v1/ingresses"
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
                    "{}<ingress TLS host>:443/tcp for each host under an Ingress's spec.tls: a TLS handshake",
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
            "RBAC: list services and list networking.k8s.io ingresses, cluster-wide (read-only); get on namespace kube-system, for a stable cluster identity (without it the asset is the API server address)",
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

/// The registry host an image reference pulls from.
pub fn registry_of(image: &str) -> String {
    let first = image.split('/').next().unwrap_or("");
    if image.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost") {
        first.to_string()
    } else {
        s("registry-1.docker.io")
    }
}

/// `docker`.
pub fn docker(ctx: &Ctx, containers: &[String], image: &str, binary: Option<&Path>) -> Plan {
    let which = if containers.is_empty() {
        s("every running container (docker ps)")
    } else {
        containers.join(", ")
    };
    let mut reads = vec![];
    if let Some(b) = binary {
        reads.push(format!("{} (copied into each container)", b.display()));
    }
    reads.push(s("inside each container: what `scan` reads there"));
    let mut runs = vec![s(
        "docker version, docker ps, docker inspect, docker image inspect",
    )];
    if binary.is_none() {
        runs.push(if ctx.online {
            format!("docker pull --platform linux/<arch> {image}; docker create, docker cp (the binary out), docker rm")
        } else {
            format!("docker create --pull never {image} (no pull: the image must be present locally), docker cp (the binary out), docker rm")
        });
    }
    runs.push(format!(
        "for {which}: docker cp pq-doctor to /tmp/.pq-doctor, docker exec -u 0 {}/tmp/.pq-doctor --json {} (the scan, as the container's root user), docker exec -u 0 to delete it",
        if ctx.gate.airgap.is_some() { "-e PQ_DOCTOR_NETWORK=off " } else { "" },
        if ctx.online { "--online" } else { "--offline" }
    ));
    let mut outbound = vec![];
    if ctx.online && binary.is_none() {
        outbound.push(format!(
            "{}:443/tcp: the Docker daemon pulls {image} (HTTPS)",
            registry_of(image)
        ));
        outbound.push(format!(
            "{}/tcp from inside each container: one HTTPS GET of {} per installed client",
            ctx.gate.trace.endpoint(),
            ctx.gate.trace.url
        ));
    } else if ctx.online {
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
        command: s("docker"),
        reads,
        runs,
        local_connections: vec![
            s("the Docker daemon, through the docker CLI (its socket, e.g. /var/run/docker.sock, or DOCKER_HOST)"),
            s("inside each container: the container's own local ports, as `scan` does"),
        ],
        outbound,
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: {
            let mut w = writes(ctx);
            w.push(s(
                "a temporary directory for the extracted binary (deleted at the end)",
            ));
            w.push(s(
                "/tmp/.pq-doctor inside each container (deleted after its audit)",
            ));
            w
        },
        privileges: vec![
            s("access to the Docker daemon (the docker group or root), which is root-equivalent on this host"),
            s("inside containers: runs as the container's root user (docker exec -u 0), read-only"),
        ],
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

/// `docker --no-exec`: the containers' filesystems, streamed from the daemon.
pub fn docker_no_exec(ctx: &Ctx, containers: &[String]) -> Plan {
    let which = if containers.is_empty() {
        s("every running container (docker ps)")
    } else {
        containers.join(", ")
    };
    Plan {
        command: s("docker --no-exec"),
        reads: vec![format!(
            "for {which}: its filesystem as a tar stream from `docker export`, read in memory (os-release, package databases, TLS libraries, runtimes, Go build info); nothing is written to disk"
        )],
        runs: vec![
            s("docker version, docker ps"),
            format!("docker export <container> for {which} (nothing runs inside the containers: no docker cp, no docker exec)"),
        ],
        local_connections: vec![s(
            "the Docker daemon, through the docker CLI (its socket, e.g. /var/run/docker.sock, or DOCKER_HOST)",
        )],
        outbound: vec![s("none: rows are inferred from versions, no handshakes")],
        inbound: vec![s(NO_INBOUND)],
        network: network(ctx),
        writes: writes(ctx),
        privileges: vec![s(
            "access to the Docker daemon (the docker group or root), which is root-equivalent on this host; nothing inside the containers",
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
    fn registries() {
        assert_eq!(registry_of("ghcr.io/fakiolinho/pq-doctor:1"), "ghcr.io");
        assert_eq!(registry_of("localhost:5000/x"), "localhost:5000");
        assert_eq!(registry_of("library/alpine"), "registry-1.docker.io");
        assert_eq!(registry_of("alpine"), "registry-1.docker.io");
    }

    #[test]
    fn docker_offline_never_pulls() {
        let p = docker(&ctx(false, &[]), &[], "ghcr.io/x/y:1", None);
        let text = render(&p);
        assert!(text.contains("--pull never"));
        assert!(!text.contains("docker pull"));
        assert!(p.outbound[0].starts_with("none"));
        let p = docker(&ctx(true, &[]), &[], "ghcr.io/x/y:1", None);
        assert!(p.outbound[0].starts_with("ghcr.io:443/tcp"));
    }
}
