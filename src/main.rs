//! pq-doctor: is this host post-quantum, layer by layer?

mod host;
mod k8s;
mod logs;
mod report;
mod ssh;
mod target;
mod tls;
mod version;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use report::{Finding, Report, Status};

#[derive(Parser)]
#[command(
    name = "pq-doctor",
    version,
    about = "Post-quantum readiness audit for this host: TLS, SSH, outbound runtimes, tunnels, databases.",
    long_about = "Run with no subcommand on a server to audit it from the inside.\n\
                  `probe` checks remote endpoints; `logs` measures what real connections negotiated.\n\n\
                  Network use: local-port handshakes, plus (unless --offline) one HTTPS request per\n\
                  runtime to https://pq.cloudflareresearch.com/cdn-cgi/trace to see what it negotiates."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,

    /// Print JSON instead of a table.
    #[arg(long, global = true)]
    json: bool,

    /// Hide the detail column.
    #[arg(long, global = true)]
    brief: bool,

    /// Exit with status 2 if any layer is not post-quantum.
    #[arg(long, global = true)]
    strict: bool,

    /// Per-connection timeout in seconds.
    #[arg(long, global = true, default_value_t = 5)]
    timeout: u64,

    /// Skip outbound checks that contact pq.cloudflareresearch.com; infer from versions instead.
    #[arg(long)]
    offline: bool,

    /// Local SSH port to probe.
    #[arg(long, default_value_t = 22)]
    ssh_port: u16,

    /// Local HTTPS port to probe.
    #[arg(long, default_value_t = 443)]
    https_port: u16,
}

#[derive(Subcommand)]
enum Cmd {
    /// Probe endpoints: host[:port], https://, tls://, ssh://, postgres://, smtp://, sips://, redis://, mongodb://
    Probe {
        #[arg(required = true)]
        targets: Vec<String>,
        /// SNI to send instead of the target host name.
        #[arg(long)]
        sni: Option<String>,
    },
    /// Discover Services and Ingresses in a Kubernetes cluster and probe them (run as a pod).
    K8s {
        /// Only these namespaces (repeatable).
        #[arg(long = "namespace", short = 'n')]
        namespaces: Vec<String>,
        /// Skip these namespaces (repeatable).
        #[arg(long = "exclude-namespace")]
        exclude_namespaces: Vec<String>,
        /// Try TLS on every TCP port, not only ones that look like TLS, SSH or databases.
        #[arg(long)]
        all_ports: bool,
        /// Don't probe Ingress TLS hosts.
        #[arg(long)]
        no_ingresses: bool,
        /// Probes to run at once.
        #[arg(long, default_value_t = 16)]
        parallel: usize,
        /// Read Services from `kubectl get svc -A -o json` output instead of the API.
        #[arg(long)]
        services_json: Option<PathBuf>,
        /// Read Ingresses from `kubectl get ingress -A -o json` output instead of the API.
        #[arg(long)]
        ingresses_json: Option<PathBuf>,
    },
    /// Count the key-exchange groups real connections negotiated (nginx $ssl_curve logs).
    Logs {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn emit(cli: &Cli, scope: &str, findings: Vec<Finding>, footer: &str) -> Result<ExitCode> {
    let fail = cli.strict && findings.iter().any(|f| f.status == Status::NotPq);
    if cli.json {
        let r = Report {
            tool: "pq-doctor",
            version: env!("CARGO_PKG_VERSION"),
            generated_at_unix: now(),
            scope: scope.to_string(),
            findings,
        };
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        if findings.is_empty() {
            println!("Nothing to report: no known services, ports or runtimes found.");
        } else {
            print!("{}", report::render_table(&findings, !cli.brief));
        }
        if !footer.is_empty() {
            println!("{footer}");
        }
    }
    Ok(if fail {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    match real_main() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pq-doctor: {e:#}");
            ExitCode::from(1)
        }
    }
}

const FOOTER: &str = "\"Post-quantum\" here means key exchange (harvest-now-decrypt-later). \
Certificates and SSH host keys are still classical almost everywhere.";

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let timeout = Duration::from_secs(cli.timeout.max(1));

    match &cli.command {
        None => {
            let opts = host::Options {
                offline: cli.offline,
                timeout,
                ssh_port: cli.ssh_port,
                https_port: cli.https_port,
            };
            let findings = host::audit(&opts);
            let mut footer = FOOTER.to_string();
            if !cli.offline {
                footer.push_str(&format!(
                    "\nOutbound rows were tested against {}.",
                    host::TRACE_URL
                ));
            }
            emit(&cli, "host", findings, &footer)
        }
        Some(Cmd::Probe { targets, sni }) => {
            let mut findings = Vec::new();
            let mut parsed = Vec::new();
            for t in targets {
                match target::parse_target(t) {
                    Ok(mut x) => {
                        x.sni = sni.clone();
                        parsed.push(x);
                    }
                    Err(e) => {
                        findings.push(Finding::new(t.clone(), Status::Unknown, format!("{e:#}")))
                    }
                }
            }
            findings.extend(target::probe_all(&parsed, timeout, 16));
            emit(&cli, "probe", findings, FOOTER)
        }
        Some(Cmd::K8s {
            namespaces,
            exclude_namespaces,
            all_ports,
            no_ingresses,
            parallel,
            services_json,
            ingresses_json,
        }) => {
            let filter = k8s::Filter {
                namespaces: namespaces.clone(),
                exclude_namespaces: exclude_namespaces.clone(),
                all_ports: *all_ports,
            };
            let read = |p: &PathBuf| -> Result<serde_json::Value> {
                let raw = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                Ok(serde_json::from_slice(&raw)?)
            };
            let mut d = k8s::Discovery::default();
            if services_json.is_some() || ingresses_json.is_some() {
                if let Some(p) = services_json {
                    k8s::services(&read(p)?, &filter, &mut d);
                }
                if let Some(p) = ingresses_json {
                    if !no_ingresses {
                        k8s::ingresses(&read(p)?, &filter, &mut d);
                    }
                }
            } else {
                let api = k8s::InCluster::from_env(timeout)?;
                k8s::services(&api.list("/api/v1/services")?, &filter, &mut d);
                if !no_ingresses {
                    match api.list("/apis/networking.k8s.io/v1/ingresses") {
                        Ok(list) => k8s::ingresses(&list, &filter, &mut d),
                        Err(e) => eprintln!("pq-doctor: skipping ingresses: {e:#}"),
                    }
                }
            }
            let findings = target::probe_all(&d.targets, timeout, *parallel);
            let mut footer = FOOTER.to_string();
            if !d.skipped.is_empty() {
                footer.push_str(&format!(
                    "\nSkipped {} port{} that look{} plaintext or unknown (e.g. {}); --all-ports tries TLS on them.",
                    d.skipped.len(),
                    if d.skipped.len() == 1 { "" } else { "s" },
                    if d.skipped.len() == 1 { "s" } else { "" },
                    d.skipped.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            emit(&cli, "k8s", findings, &footer)
        }
        Some(Cmd::Logs { files }) => {
            let stats = logs::scan(files)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
                return Ok(ExitCode::SUCCESS);
            }
            let Some(pct) = stats.pq_percent() else {
                println!(
                    "Read {} lines but found no key-exchange group in them.\n{}",
                    stats.lines,
                    logs::NGINX_HINT
                );
                return Ok(ExitCode::SUCCESS);
            };
            let mut findings = vec![Finding::new(
                "Post-quantum share",
                if stats.pq == stats.with_group {
                    Status::Pq
                } else if stats.pq > 0 {
                    Status::Partial
                } else {
                    Status::NotPq
                },
                format!("{pct:.1}% of {} TLS connections", stats.with_group),
            )];
            for (g, n) in &stats.groups {
                let pq = tls::is_pq_group(g);
                findings.push(Finding::new(
                    format!("  {g}"),
                    if pq { Status::Pq } else { Status::NotPq },
                    format!("{n} connections"),
                ));
            }
            emit(&cli, "logs", findings, "")
        }
    }
}
