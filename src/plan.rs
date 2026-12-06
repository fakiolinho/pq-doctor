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
    /// Ports pq-doctor listens on: always none.
    pub inbound: Vec<String>,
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
}

const NO_INBOUND: &str = "none: pq-doctor opens no listening port";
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

const TRACE_HOST: &str = "pq.cloudflareresearch.com";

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
fn target_lines(targets: &[Target], what: &str) -> Vec<String> {
    let mut v: Vec<String> = targets
        .iter()
        .map(|t| {
            format!(
                "{}:{}/tcp: {}{}",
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
    v.extend(dns_line(targets.iter().map(|t| t.host.as_str())));
    v
}

fn dns_line<'a>(hosts: impl Iterator<Item = &'a str>) -> Option<String> {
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
            if ctx.online {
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
    let mut outbound = Vec::new();
    if ctx.online {
        outbound.push(format!(
            "{TRACE_HOST}:443/tcp: one HTTPS GET of /cdn-cgi/trace per installed client ({})",
            crate::host::OUTBOUND_CLIENTS.join(", ")
        ));
        outbound.push(s(
            "api.github.com:443/tcp, or the GitHub Enterprise hosts in ~/.config/gh/hosts.yml: a TLS handshake only (no HTTP request, no credentials), if gh is installed",
        ));
        outbound.push(format!(
            "DNS lookups through the system resolver (53/udp and 53/tcp) for {TRACE_HOST} and the gh hosts"
        ));
    } else {
        outbound.push(s(
            "none (offline by default; outbound rows are inferred from library versions; --online tests them)",
        ));
    }
    if !ctx.domains.is_empty() {
        if outbound.len() == 1 && !ctx.online {
            outbound.clear();
        }
        for d in ctx.domains {
            outbound.push(format!(
                "{d}:443/tcp: TLS handshake (--domain, the outside view)"
            ));
            outbound.push(format!(
                "{d}:22/tcp: SSH key-exchange negotiation (--domain)"
            ));
        }
        outbound.extend(dns_line(ctx.domains.iter().map(String::as_str)));
    }
    Plan {
        command: s(command),
        reads,
        runs,
        local_connections: local,
        outbound,
        inbound: vec![s(NO_INBOUND)],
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
    let mut outbound = target_lines(targets, "");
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
    match discovered {
        Some(t) => {
            outbound.extend(target_lines(t, ""));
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
                (Ok(h), p) => format!("{h}:{}/tcp", p.unwrap_or_else(|_| "443".into())),
                _ => s("$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT/tcp (unset here: not in a pod)"),
            };
            outbound.push(format!(
                "{api}: the Kubernetes API, HTTPS (certificate verified against the cluster CA): GET /api/v1/services{}",
                if no_ingresses {
                    ""
                } else {
                    " and /apis/networking.k8s.io/v1/ingresses"
                }
            ));
            outbound.push(format!(
                "<service>.<namespace>.svc:<port>/tcp for each Service port that {} (and ExternalName targets): a TLS handshake or SSH key exchange",
                if all_ports {
                    "is TCP (--all-ports)"
                } else {
                    "looks like TLS, SSH or a database"
                }
            ));
            if !no_ingresses {
                outbound.push(s("<ingress TLS host>:443/tcp for each host under an Ingress's spec.tls: a TLS handshake"));
            }
            outbound.push(s(
                "DNS lookups through the pod's resolver (cluster DNS, 53/udp and 53/tcp) for those names",
            ));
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
            "RBAC: list services and list networking.k8s.io ingresses, cluster-wide (read-only)",
        ));
    }
    Plan {
        command: s("k8s"),
        reads,
        runs: vec![s("nothing")],
        local_connections: vec![s("none")],
        outbound,
        inbound: vec![s(NO_INBOUND)],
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
        "for {which}: docker cp pq-doctor to /tmp/.pq-doctor, docker exec -u 0 /tmp/.pq-doctor --json {} (the scan, as the container's root user), docker exec -u 0 to delete it",
        if ctx.online { "--online" } else { "--offline" }
    ));
    let mut outbound = vec![];
    if ctx.online && binary.is_none() {
        outbound.push(format!(
            "{}:443/tcp: the Docker daemon pulls {image} (HTTPS)",
            registry_of(image)
        ));
        outbound.push(format!(
            "{TRACE_HOST}:443/tcp from inside each container: one HTTPS GET per installed client"
        ));
    } else if ctx.online {
        outbound.push(format!(
            "{TRACE_HOST}:443/tcp from inside each container: one HTTPS GET per installed client"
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
            v.extend(dns_line(t.iter().map(|(h, _)| h.as_str())));
            v
        }
    };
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
        Ctx {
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
        assert!(!render(&p).contains(TRACE_HOST));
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
        assert!(crate::host::TRACE_URL.contains(TRACE_HOST));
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
