//! pq-doctor: is this host post-quantum, layer by layer?

mod apache;
mod app;
mod cbom;
mod cert;
mod docker;
mod heal;
mod host;
mod html;
mod k8s;
mod logs;
mod outside;
mod pcap;
mod progress;
mod quic;
mod report;
mod services;
mod shell;
mod ssh;
mod target;
mod telephony;
mod tls;
mod ui;
mod version;
mod windows;
mod workstation;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

use report::{Finding, Report, Status};

#[derive(Parser)]
#[command(
    name = "pq-doctor",
    version,
    about = "Post-quantum readiness audit: TLS, SSH, outbound runtimes, tunnels, databases, containers.",
    long_about = "Start with `pq-doctor scan` on a machine to audit it from the inside, then\n\
                  `pq-doctor heal` for the fix plan. `probe` checks remote endpoints; `logs` shows\n\
                  what real connections negotiated; `pcap` reads handshakes from a packet capture\n\
                  (phones, TVs, IoT, terminals); `app` reads a mobile app package (APK, AAB, IPA).\n\
                  With no command, pq-doctor runs `scan`.\n\n\
                  Network use: local-port handshakes, plus (unless --offline) one HTTPS request per\n\
                  runtime to https://pq.cloudflareresearch.com/cdn-cgi/trace to see what it negotiates."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,

    /// Output format: table, json, or html (a self-contained report to open in a browser).
    #[arg(
        long,
        global = true,
        value_enum,
        default_value = "table",
        value_name = "FORMAT"
    )]
    format: Format,

    /// Print JSON instead of a table (same as --format json).
    #[arg(long, global = true, conflicts_with = "format")]
    json: bool,

    /// Print a CycloneDX 1.6 CBOM (cryptography bill of materials) instead of a table.
    #[arg(long, global = true, conflicts_with_all = ["json", "format"])]
    cbom: bool,

    /// Write the output to this file instead of stdout.
    #[arg(short = 'o', long, global = true, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Hide the detail column.
    #[arg(long, global = true)]
    brief: bool,

    /// Exit with status 2 if any layer is not post-quantum.
    #[arg(long, global = true)]
    strict: bool,

    /// After the table, print a step-by-step fix plan for every row that isn't post-quantum.
    #[arg(long, global = true)]
    fix: bool,

    /// Color: auto (only on a terminal, and not when NO_COLOR is set), always or never.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    color: ui::ColorChoice,

    /// Expand summary rows: list each installed runtime version and each container.
    #[arg(short = 'v', long, global = true)]
    verbose: bool,

    /// Table layout: plain (aligned rows) or boxed (a bordered table).
    #[arg(long, global = true, value_enum, default_value = "plain")]
    style: ui::Layout,

    /// Per-connection timeout in seconds.
    #[arg(long, global = true, default_value_t = 5)]
    timeout: u64,

    /// Skip outbound checks that contact pq.cloudflareresearch.com; infer from versions instead.
    #[arg(long, global = true)]
    offline: bool,

    /// Local SSH port to probe.
    #[arg(long, global = true, default_value_t = 22)]
    ssh_port: u16,

    /// Local HTTPS port to probe.
    #[arg(long, global = true, default_value_t = 443)]
    https_port: u16,

    /// Read config files (Asterisk, FreeSWITCH, Kamailio) under this directory instead of /.
    #[arg(long, global = true, default_value = "/")]
    config_root: PathBuf,

    /// Also check this host from the outside: connect to this public name the way clients do
    /// (DNS, CDN, load balancer) for HTTPS and SSH, and compare with the inside view (repeatable).
    #[arg(long = "domain", global = true)]
    domains: Vec<String>,
}

/// What `--format` selects. New formats (markdown, sarif) slot in here and
/// in [`emit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    /// Aligned rows for a terminal (the default).
    Table,
    /// The report as JSON (also `--json`).
    Json,
    /// A single self-contained HTML file: summary, grouped tables, fix plan.
    Html,
}

impl Cli {
    fn format(&self) -> Format {
        if self.json {
            Format::Json
        } else {
            self.format
        }
    }

    /// Colour for the table: never into a file unless asked.
    fn color(&self) -> ui::ColorChoice {
        match (self.color, &self.output) {
            (ui::ColorChoice::Auto, Some(_)) => ui::ColorChoice::Never,
            (c, _) => c,
        }
    }

    /// Print the output, or write it to `--output`.
    fn deliver(&self, text: &str) -> Result<()> {
        use std::io::{IsTerminal, Write};
        let Some(path) = &self.output else {
            let mut out = std::io::stdout().lock();
            out.write_all(text.as_bytes())?;
            return Ok(out.flush()?);
        };
        std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        eprintln!("Wrote {}", path.display());
        if self.format() == Format::Html && std::io::stderr().is_terminal() {
            let open = if cfg!(target_os = "macos") {
                "open"
            } else if cfg!(windows) {
                "start"
            } else {
                "xdg-open"
            };
            eprintln!("Open it in a browser: {open} {}", path.display());
        }
        Ok(())
    }

    fn report(
        &self,
        scope: &str,
        findings: Vec<Finding>,
        summary: Option<serde_json::Value>,
    ) -> Report {
        Report {
            tool: "pq-doctor",
            version: env!("CARGO_PKG_VERSION"),
            generated_at_unix: now(),
            scope: scope.to_string(),
            summary,
            findings,
        }
    }

    /// The HTML page for a report.
    fn html(&self, report: &Report, footer: &str, heal: bool) -> Result<String> {
        let local = matches!(report.scope.as_str(), "host" | "heal")
            && !matches!(&self.command, Some(Cmd::Heal { from: Some(_) }));
        let meta = html::Meta {
            command: html::command_line(),
            host: if local { html::hostname() } else { None },
            footer: footer.to_string(),
            heal,
        };
        Ok(html::render(&serde_json::to_value(report)?, &meta))
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Audit this machine from the inside: TLS libraries, servers, SSH, outbound runtimes, databases, developer tools (the default)
    Scan,
    /// Probe endpoints: host[:port], https://, tls://, ssh://, postgres://, mysql://, mssql://, oracle://, cockroach://, nats://, kafka://, amqps://, etcd://, vault://, smtp://, sips://, wss://, turns://, redis://, mongodb://, qdrant://, ...
    Probe {
        /// Endpoints, e.g. example.com, db.internal:5432, ssh://git.example.com, sips://pbx:5061
        targets: Vec<String>,
        /// Read more targets from a file: one per line, blank lines and # comments ignored.
        #[arg(long = "file", short = 'f')]
        files: Vec<PathBuf>,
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
    /// Audit running Docker containers from the host: each one's TLS library, runtimes and services.
    Docker {
        /// Containers to audit (names or IDs). Default: every running container.
        containers: Vec<String>,
        /// Image to take the static Linux pq-doctor from.
        #[arg(long, default_value = concat!("ghcr.io/fakiolinho/pq-doctor:", env!("CARGO_PKG_VERSION")))]
        image: String,
        /// Use this static Linux pq-doctor binary instead of pulling the image.
        #[arg(long)]
        binary: Option<PathBuf>,
    },
    /// Print a step-by-step fix plan for this host (or for a saved --json report). Changes nothing.
    Heal {
        /// Heal a report saved with --json (from any command, any machine) instead of auditing this host.
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Count the key-exchange groups real connections negotiated (nginx $ssl_curve logs).
    Logs {
        /// Access-log files whose lines include the key-exchange group (nginx $ssl_curve)
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Read TLS and SSH handshakes from packet captures (tcpdump, Wireshark): a verdict per connection, for any device.
    Pcap {
        /// Capture files: .pcap or .pcapng, e.g. from `tcpdump -w capture.pcap`
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Contact the named servers of connections that started before the capture (TLS handshakes, no data) to judge them.
        #[arg(long)]
        probe: bool,
    },
    /// Read a mobile app package (.apk, .aab, .ipa or an .app bundle): the TLS stacks it ships and whether they can offer ML-KEM.
    App {
        /// App packages: .apk, .aab, .ipa, or an .app directory (iOS or macOS)
        #[arg(required = true)]
        packages: Vec<PathBuf>,
    },
    /// Print a shell completion script: bash, zsh, fish, powershell or elvish (see the install docs for where it goes).
    Completions {
        /// The shell to complete for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the man page (roff), e.g. `pq-doctor man > pq-doctor.1`.
    Man,
}

/// Write generated text to stdout; a closed pipe (`| head`) is not an error.
fn print_bytes(bytes: &[u8]) -> Result<ExitCode> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(ExitCode::SUCCESS),
    }
}

/// A saved `--json` report, as `heal --from` reads it.
#[derive(serde::Deserialize)]
struct ReportIn {
    findings: Vec<Finding>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Color for the spinner on stderr, following `--color`.
fn spin_color(c: ui::ColorChoice) -> bool {
    use std::io::IsTerminal;
    match c {
        ui::ColorChoice::Always => true,
        ui::ColorChoice::Never => false,
        ui::ColorChoice::Auto => {
            std::io::stderr().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        }
    }
}

fn emit(
    cli: &Cli,
    scope: &str,
    findings: Vec<Finding>,
    footer: &str,
    os: &heal::Os,
) -> Result<ExitCode> {
    emit_with(cli, scope, findings, footer, os, None)
}

/// A summary above the rows: text lines (headings, and entries starting
/// with "- ") and the same as JSON.
struct Summary {
    lines: Vec<String>,
    json: serde_json::Value,
}

fn emit_with(
    cli: &Cli,
    scope: &str,
    mut findings: Vec<Finding>,
    footer: &str,
    os: &heal::Os,
    summary: Option<Summary>,
) -> Result<ExitCode> {
    heal::attach(&mut findings, os);
    if scope == "host" {
        report::assign_sections(&mut findings);
    }
    let fail = cli.strict && findings.iter().any(|f| f.status == Status::NotPq);
    let out = if cli.cbom {
        let bom = cbom::build(&findings, scope, now() as i64, &cbom::serial());
        format!("{}\n", serde_json::to_string_pretty(&bom)?)
    } else {
        match cli.format() {
            Format::Json => format!(
                "{}\n",
                serde_json::to_string_pretty(&cli.report(
                    scope,
                    findings,
                    summary.map(|s| s.json)
                ))?
            ),
            Format::Html => {
                let summary = summary.map(|s| s.json);
                cli.html(&cli.report(scope, findings, summary), footer, false)?
            }
            Format::Table => table(cli, scope, &findings, footer, os, summary.as_ref()),
        }
    };
    cli.deliver(&out)?;
    Ok(if fail {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

/// The command under the table that leads to the fix plan. Linux needs
/// root to read server configs; macOS and Windows don't use `sudo` for it.
fn fix_hint(scope: &str, os: &heal::Os) -> &'static str {
    match (scope, os) {
        ("host", heal::Os::Mac | heal::Os::Container(_)) => "pq-doctor heal",
        ("host", heal::Os::Other(name)) if name == "windows" => "pq-doctor heal",
        ("host", _) => "sudo pq-doctor heal",
        _ => "add --fix",
    }
}

/// Summary lines for the terminal: headings in bold, entries indented and
/// wrapped.
fn summary_text(lines: &[String], st: &ui::Style) -> String {
    let mut out = String::new();
    for l in lines {
        match l.strip_prefix("- ") {
            Some(e) => {
                for (i, w) in ui::wrap(e, st.width.saturating_sub(8)).iter().enumerate() {
                    let lead = if i == 0 { "    - " } else { "      " };
                    out.push_str(&format!("{lead}{w}\n"));
                }
            }
            None => out.push_str(&format!("  {}\n", st.bold(l))),
        }
    }
    out
}

/// The terminal table, its notes and the fix plan or its hint.
fn table(
    cli: &Cli,
    scope: &str,
    findings: &[Finding],
    footer: &str,
    os: &heal::Os,
    summary: Option<&Summary>,
) -> String {
    let mut out = String::new();
    let mut st = ui::Style::detect(cli.color(), cli.style);
    st.verbose = cli.verbose;
    if findings.is_empty() {
        out.push_str("Nothing to report: no known services, ports or runtimes found.\n");
    } else {
        let table = ui::render(findings, scope, !cli.brief, &st);
        match summary.filter(|s| !s.lines.is_empty()) {
            // The summary goes under the title, above the rows.
            Some(s) => {
                let (title, rows) = table.split_once("\n\n").unwrap_or(("", &table));
                out.push_str(&format!(
                    "{title}\n\n{}\n{rows}",
                    summary_text(&s.lines, &st)
                ));
            }
            None => out.push_str(&table),
        }
        if let Some(h) = ui::verbose_hint(findings, &st) {
            out.push_str(&ui::note(&h, &st));
        }
    }
    if !footer.is_empty() {
        for line in footer.lines() {
            out.push_str(&ui::note(line, &st));
        }
    }
    if cli.fix {
        out.push_str(&format!("\n{}\n", heal::render(findings, &st)));
    } else if findings.iter().any(|f| f.fix.is_some()) {
        out.push_str(&format!(
            "\n  {} {}\n",
            st.dim("Fix plan:"),
            st.code(fix_hint(scope, os))
        ));
    }
    out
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

const FOOTER: &str = "Post-quantum = key exchange (protects recorded traffic). \
Certificates and SSH host keys are still classical almost everywhere.";

fn real_main() -> Result<ExitCode> {
    // Inside a container, after `pq-doctor docker` ran us: remove this copy.
    if docker::remove_self_if_asked() {
        return Ok(ExitCode::SUCCESS);
    }
    // The logo, like other CLIs: above --help and --version on a color
    // terminal. Piped output (scripts, `brew test`) stays plain.
    let st = ui::Style::detect(ui::ColorChoice::Auto, ui::Layout::Plain);
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && matches!(args[1].as_str(), "-V" | "--version") {
        if st.color {
            print!("{}", st.banner("https://fakiolinho.github.io/pq-doctor/"));
        } else {
            println!("pq-doctor {}", env!("CARGO_PKG_VERSION"));
        }
        return Ok(ExitCode::SUCCESS);
    }
    let mut cmd = Cli::command();
    if st.color {
        cmd = cmd.before_help(st.banner("https://fakiolinho.github.io/pq-doctor/"));
    }
    let cli = Cli::from_arg_matches(&cmd.get_matches())?;
    let timeout = Duration::from_secs(cli.timeout.max(1));

    match &cli.command {
        Some(Cmd::Completions { shell }) => {
            print_bytes(&shell::completions(Cli::command(), *shell))
        }
        Some(Cmd::Man) => print_bytes(&shell::man(Cli::command())?),
        None | Some(Cmd::Scan) => {
            let opts = host::Options {
                config_root: cli.config_root.clone(),
                offline: cli.offline,
                timeout,
                ssh_port: cli.ssh_port,
                https_port: cli.https_port,
            };
            let spin = progress::start("Checking this host", spin_color(cli.color));
            let mut findings = host::audit(&opts);
            if !cli.domains.is_empty() {
                progress::step(format!("Checking {} from outside", cli.domains.join(", ")));
                let outside = outside::probe(&cli.domains, timeout);
                let compared = outside::compare(&findings, &outside);
                findings.extend(outside);
                findings.extend(compared);
            }
            drop(spin);
            let mut footer = FOOTER.to_string();
            if !cli.offline {
                footer.push_str(&format!(
                    "\nOutbound rows made one request each to {}.",
                    host::TRACE_URL
                ));
            }
            emit(&cli, "host", findings, &footer, &heal::Os::detect())
        }
        Some(Cmd::Probe {
            targets,
            files,
            sni,
        }) => {
            let mut findings = Vec::new();
            let mut parsed = Vec::new();
            let mut all = targets.clone();
            for f in files {
                let text = std::fs::read_to_string(f)
                    .with_context(|| format!("reading {}", f.display()))?;
                all.extend(target::targets_from_list(&text));
            }
            if all.is_empty() {
                anyhow::bail!("nothing to probe: give targets or --file");
            }
            for t in &all {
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
            let spin = progress::start("Probing", spin_color(cli.color));
            findings.extend(target::probe_all(&parsed, timeout, 16));
            drop(spin);
            emit(&cli, "probe", findings, FOOTER, &heal::Os::Remote)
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
                        Err(e) => progress::note(&format!("pq-doctor: skipping ingresses: {e:#}")),
                    }
                }
            }
            let spin = progress::start("Probing", spin_color(cli.color));
            let findings = target::probe_all(&d.targets, timeout, *parallel);
            drop(spin);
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
            emit(&cli, "k8s", findings, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Docker {
            containers,
            image,
            binary,
        }) => {
            let opts = docker::Options {
                containers: containers.clone(),
                offline: cli.offline,
                timeout_secs: cli.timeout.max(1),
                image: image.clone(),
                binary: binary.clone(),
            };
            let spin = progress::start("Looking for containers", spin_color(cli.color));
            let findings = docker::audit(&opts);
            drop(spin);
            emit(&cli, "docker", findings?, FOOTER, &heal::Os::Remote)
        }
        Some(Cmd::Heal { from }) => {
            let (mut findings, os) = match from {
                Some(p) => {
                    let raw =
                        std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                    let report: ReportIn = serde_json::from_slice(&raw).with_context(|| {
                        format!("{} is not a pq-doctor --json report", p.display())
                    })?;
                    let mut fs = report.findings;
                    for f in &mut fs {
                        if f.check.is_empty() {
                            f.check = report::check_for_layer(&f.layer).to_string();
                        }
                    }
                    (fs, heal::Os::Remote)
                }
                None => {
                    let opts = host::Options {
                        config_root: cli.config_root.clone(),
                        offline: cli.offline,
                        timeout,
                        ssh_port: cli.ssh_port,
                        https_port: cli.https_port,
                    };
                    let _spin = progress::start("Checking this host", spin_color(cli.color));
                    (host::audit(&opts), heal::Os::detect())
                }
            };
            heal::attach(&mut findings, &os);
            let fail = cli.strict && findings.iter().any(|f| f.status == Status::NotPq);
            let out = match cli.format() {
                Format::Json => format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cli.report("heal", findings, None))?
                ),
                Format::Html => {
                    let mut footer = FOOTER.to_string();
                    if from.is_none() && !cli.offline {
                        footer.push_str(&format!(
                            "\nOutbound rows made one request each to {}.",
                            host::TRACE_URL
                        ));
                    }
                    cli.html(&cli.report("heal", findings, None), &footer, true)?
                }
                Format::Table => {
                    let st = ui::Style::detect(cli.color(), cli.style);
                    format!(
                        "{}{}",
                        ui::heal_header(&findings, &st),
                        heal::render(&findings, &st)
                    )
                }
            };
            cli.deliver(&out)?;
            Ok(if fail {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }
        Some(Cmd::Logs { files }) => {
            let spin = progress::start("Reading the logs", spin_color(cli.color));
            let stats = logs::scan(files);
            drop(spin);
            let stats = stats?;
            if cli.format() == Format::Json {
                cli.deliver(&format!("{}\n", serde_json::to_string_pretty(&stats)?))?;
                let classical_seen = stats.pq < stats.with_group;
                return Ok(if cli.strict && classical_seen {
                    ExitCode::from(2)
                } else {
                    ExitCode::SUCCESS
                });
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
            emit(&cli, "logs", findings, "", &heal::Os::Remote)
        }
        Some(Cmd::Pcap { files, probe }) => {
            let spin = progress::start("Reading the capture", spin_color(cli.color));
            let analysis = pcap::scan(files);
            drop(spin);
            let mut analysis = analysis?;
            let targets = pcap::probe_targets(&analysis);
            if *probe && !cli.offline && !targets.is_empty() {
                let _spin = progress::start(
                    &format!("Probing {} servers", targets.len()),
                    spin_color(cli.color),
                );
                let mut results = Vec::new();
                for chunk in targets.chunks(16) {
                    let got: Vec<pcap::ProbeResult> = std::thread::scope(|s| {
                        let hs: Vec<_> = chunk
                            .iter()
                            .map(|(host, port)| {
                                s.spawn(move || {
                                    tls::probe(
                                        host,
                                        *port,
                                        Some(host),
                                        tls::StartTls::None,
                                        timeout,
                                    )
                                })
                            })
                            .collect();
                        hs.into_iter()
                            .map(|h| match h.join() {
                                Ok(r) => r.into(),
                                Err(_) => pcap::ProbeResult::Failed("probe panicked".into()),
                            })
                            .collect()
                    });
                    results.extend(chunk.iter().cloned().zip(got).map(|((h, p), r)| (h, p, r)));
                }
                pcap::apply_probes(&mut analysis, &results);
            }
            let (mut findings, footer) = pcap::findings(&analysis);
            if findings.is_empty() {
                findings.push(
                    Finding::new(
                        "capture",
                        Status::Info,
                        format!(
                            "no TLS, SSH or QUIC handshakes in {} packets",
                            analysis.packets
                        ),
                    )
                    .with_check("pcap"),
                );
            }
            let summary = pcap::summary(&analysis);
            let summary = Summary {
                lines: summary.lines(),
                json: serde_json::to_value(&summary)?,
            };
            emit_with(
                &cli,
                "pcap",
                findings,
                &footer,
                &heal::Os::Remote,
                Some(summary),
            )
        }
        Some(Cmd::App { packages }) => {
            let spin = progress::start("Reading the app", spin_color(cli.color));
            let scan = app::scan_paths(packages);
            drop(spin);
            let scan = scan?;
            emit(&cli, "app", scan.findings, &scan.footer, &heal::Os::Remote)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fix_hint_uses_sudo_only_on_linux() {
        assert_eq!(fix_hint("host", &heal::Os::Mac), "pq-doctor heal");
        assert_eq!(
            fix_hint("host", &heal::Os::Other("windows".into())),
            "pq-doctor heal"
        );
        assert_eq!(
            fix_hint("host", &heal::Os::Ubuntu(24, 4)),
            "sudo pq-doctor heal"
        );
        assert_eq!(
            fix_hint("host", &heal::Os::RhelLike(9)),
            "sudo pq-doctor heal"
        );
        assert_eq!(
            fix_hint("host", &heal::Os::Other("linux".into())),
            "sudo pq-doctor heal"
        );
        assert_eq!(fix_hint("probe", &heal::Os::Remote), "add --fix");
    }
}
