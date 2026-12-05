//! pq-doctor: is this host post-quantum, layer by layer?

mod host;
mod logs;
mod report;
mod ssh;
mod tls;
mod version;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};

use report::{Finding, Report, Status};
use tls::StartTls;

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
    /// Probe remote endpoints: host[:port], https://, tls://, ssh://, postgres://, smtp://
    Probe {
        #[arg(required = true)]
        targets: Vec<String>,
        /// SNI to send instead of the target host name.
        #[arg(long)]
        sni: Option<String>,
    },
    /// Count the key-exchange groups real connections negotiated (nginx $ssl_curve logs).
    Logs {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tls(StartTls),
    Ssh,
}

#[derive(Debug, PartialEq, Eq)]
struct Target {
    kind: Kind,
    host: String,
    port: u16,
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

fn parse_target(t: &str) -> Result<Target> {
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
        Some("https") | Some("tls") => (Kind::Tls(StartTls::None), 443),
        Some("ssh") => (Kind::Ssh, 22),
        Some("postgres") | Some("postgresql") | Some("pg") => (Kind::Tls(StartTls::Postgres), 5432),
        Some("smtp") => (Kind::Tls(StartTls::Smtp), 25),
        Some(other) => bail!("unknown scheme {other}://"),
        None => match port {
            Some(22) => (Kind::Ssh, 22),
            Some(5432) => (Kind::Tls(StartTls::Postgres), 5432),
            Some(25) | Some(587) => (Kind::Tls(StartTls::Smtp), 25),
            _ => (Kind::Tls(StartTls::None), 443),
        },
    };
    Ok(Target {
        kind,
        host,
        port: port.unwrap_or(default_port),
    })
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
            for t in targets {
                let target = match parse_target(t) {
                    Ok(x) => x,
                    Err(e) => {
                        findings.push(Finding::new(t.clone(), Status::Unknown, format!("{e:#}")));
                        continue;
                    }
                };
                let label = format!("{}:{}", target.host, target.port);
                findings.push(match target.kind {
                    Kind::Ssh => host::ssh_finding(
                        &format!("ssh {label}"),
                        ssh::probe(&target.host, target.port, timeout),
                    ),
                    Kind::Tls(mode) => {
                        let name = match mode {
                            StartTls::None => "tls",
                            StartTls::Postgres => "postgres",
                            StartTls::Smtp => "smtp",
                        };
                        host::tls_finding(
                            &format!("{name} {label}"),
                            tls::probe(&target.host, target.port, sni.as_deref(), mode, timeout),
                        )
                    }
                });
            }
            emit(&cli, "probe", findings, FOOTER)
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

#[cfg(test)]
mod tests {
    use super::*;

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
            Target {
                kind: Kind::Tls(StartTls::Postgres),
                host: "db.internal".into(),
                port: 5432
            }
        );
        assert_eq!(
            parse_target("mx.example.com:587").unwrap().kind,
            Kind::Tls(StartTls::Smtp)
        );
        let v6 = parse_target("[::1]:8443").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 8443));
        assert!(parse_target("ftp://x").is_err());
        assert!(parse_target("h:notaport").is_err());
    }
}
