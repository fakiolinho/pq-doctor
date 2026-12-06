//! pq-doctor: is this host post-quantum, layer by layer?

mod apache;
mod app;
mod cbom;
mod cert;
mod docker;
mod export;
mod heal;
mod host;
mod html;
mod identity;
mod image;
mod k8s;
mod logs;
mod net;
mod outside;
mod par;
mod pcap;
mod plan;
mod privs;
mod progress;
mod push;
mod quic;
mod redact;
mod report;
mod services;
mod shell;
mod ssh;
mod target;
mod telephony;
mod tls;
mod traceserver;
mod ui;
mod verify;
mod version;
mod windows;
mod workstation;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::parser::ValueSource;
use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use report::{Coverage, Finding, Report, Status};

#[derive(Parser)]
#[command(
    name = "pq-doctor",
    version,
    about = "Post-quantum readiness audit: TLS, SSH, outbound runtimes, tunnels, databases, containers.",
    long_about = "Start with `pq-doctor scan` on a machine to audit it from the inside, then\n\
                  `pq-doctor heal` for the fix plan. `probe` checks remote endpoints; `logs` shows\n\
                  what real connections negotiated; `pcap` reads handshakes from a packet capture\n\
                  (phones, TVs, IoT, terminals); `app` reads a mobile app package (APK, AAB, IPA);\n\
                  `image` reads a container image's layers without running it.\n\
                  With no command, pq-doctor runs `scan`.\n\n\
                  Network use: offline by default. `scan` connects only to this machine's own ports\n\
                  (127.0.0.1) and infers outbound runtimes from their library versions. --online adds\n\
                  one HTTPS request per runtime to https://pq.cloudflareresearch.com/cdn-cgi/trace and\n\
                  lets `docker` pull its image. `probe`, `k8s`, `docker` and --domain contact only the\n\
                  targets you name or the cluster/daemon lists. pq-doctor never listens on a port,\n\
                  except `trace-server`, which you start explicitly. Every run ends with what it contacted.\n\n\
                  Air-gapped: `network = \"off\"` in /etc/pq-doctor/config.toml, PQ_DOCTOR_NETWORK=off or\n\
                  --airgapped: nothing but this machine is contacted, whatever the flags.\n\n\
                  Privileges: none needed. Run as an ordinary user; running as root (or on Linux with\n\
                  CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE) adds root-only configs and other users' processes.\n\
                  --plan prints what a command would read and contact, and does nothing."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,

    /// Output format: table, json, html (a self-contained report to open in a browser), markdown
    /// (summary and table, for issues and PRs) or sarif (SARIF 2.1.0, for GitHub code scanning).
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

    /// Write the output to this file instead of stdout.
    #[arg(short = 'o', long, global = true, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Color: auto (only on a terminal, and not when NO_COLOR is set), always or never.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    color: ui::ColorChoice,

    /// Expand summary rows: list each installed runtime version and each container.
    #[arg(short = 'v', long, global = true)]
    verbose: bool,

    /// Table layout: plain (aligned rows) or boxed (a bordered table).
    #[arg(long, global = true, value_enum, default_value = "plain")]
    style: ui::Layout,

    /// Allow outbound checks: one HTTPS request per runtime to pq.cloudflareresearch.com:443 (and a
    /// TLS handshake with gh's API hosts); `docker` may pull its image. Off: rows are inferred from versions.
    #[arg(long, global = true)]
    online: bool,

    /// Air-gapped: connect to nothing but this machine (loopback and its own addresses), whatever the
    /// other flags; names are not looked up. Also set by PQ_DOCTOR_NETWORK=off or, machine-wide and
    /// beyond any flag, by `network = "off"` in /etc/pq-doctor/config.toml.
    #[arg(long, global = true)]
    airgapped: bool,

    /// Fetch the outbound checks' trace from this HTTPS URL (e.g. a `pq-doctor trace-server`) instead
    /// of https://pq.cloudflareresearch.com/cdn-cgi/trace. Needs --online unless it is on this machine.
    #[arg(long, global = true, value_name = "URL")]
    trace_url: Option<String>,

    /// The default now: nothing leaves this machine unless --online is given. Accepted for old scripts.
    #[arg(long, global = true, hide = true, conflicts_with = "online")]
    offline: bool,

    /// Name the report (JSON, HTML, Markdown, SARIF): its `asset` field. Default: the hostname; for
    /// `k8s` the cluster (kube-system namespace UID, or the kubectl context with --services-json /
    /// --ingresses-json); for `probe` with one target, that host:port.
    #[arg(long, global = true, value_name = "NAME", value_parser = identity::parse_asset)]
    asset: Option<String>,

    /// Add a label to reports' `labels` object, e.g. env=prod (repeatable). Keys: 1 to 63 of
    /// A-Z a-z 0-9 _ . -; values: up to 256 characters, no control characters.
    #[arg(long = "asset-label", global = true, value_name = "KEY=VALUE", value_parser = identity::parse_label)]
    asset_labels: Vec<(String, String)>,

    /// Dry run: print what the command would read, run and connect to, and the privileges it needs,
    /// then exit without doing it.
    #[arg(long, global = true)]
    plan: bool,

    /// Replace host names, IP addresses, file paths and user names in the output (every format)
    /// with stable pseudonyms, and leave out the machine id: a report to share outside the team.
    /// Statuses, checks, versions and groups stay.
    #[arg(long, global = true)]
    redact: bool,

    /// The key for --redact's pseudonyms (implies --redact): the same key gives the same pseudonyms
    /// across runs. Default: a random key per run. Also read from PQ_DOCTOR_REDACT_KEY.
    #[arg(long, global = true, value_name = "KEY")]
    redact_key: Option<String>,

    /// The scan options, for `pq-doctor` with no command (which runs `scan`).
    #[command(
        flatten,
        next_help_heading = "Scan options (with no command, pq-doctor runs scan)"
    )]
    scan: ScanArgs,

    // Resolved from the command's own options by [`Cli::resolve`]; the rest
    // of the program reads these. Defaults where a command has no such option.
    #[arg(skip)]
    cbom: bool,
    #[arg(skip)]
    brief: bool,
    #[arg(skip)]
    fix: bool,
    #[arg(skip)]
    strict: bool,
    #[arg(skip)]
    min_coverage: Option<u8>,
    #[arg(skip = 5u64)]
    timeout: u64,
    #[arg(skip = 22u16)]
    ssh_port: u16,
    #[arg(skip = 443u16)]
    https_port: u16,
    #[arg(skip = PathBuf::from("/"))]
    config_root: PathBuf,
    /// The scope's default asset, set by the command (see [`Cli::default_asset`]).
    #[arg(skip)]
    scope_asset: std::cell::OnceCell<String>,
    #[arg(skip)]
    domains: Vec<String>,
}

/// Write a report file readable only by its owner (0600 on unix): reports
/// hold host names, addresses and versions. An existing file is truncated
/// and its mode tightened too.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let mut f = opts.open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)?;
        f.flush()
    }
    #[cfg(not(unix))]
    {
        let mut f = opts.open(path)?;
        f.write_all(bytes)?;
        f.flush()
    }
}

/// What `--format` selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    /// Aligned rows for a terminal (the default).
    Table,
    /// The report as JSON (also `--json`).
    Json,
    /// A single self-contained HTML file: summary, grouped tables, fix plan.
    Html,
    /// A summary and a Markdown table, for issues, PRs and wikis.
    Markdown,
    /// SARIF 2.1.0, for GitHub code scanning (results for rows that aren't PQ ready).
    Sarif,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Table => "table",
            Format::Json => "json",
            Format::Html => "html",
            Format::Markdown => "markdown",
            Format::Sarif => "sarif",
        }
    }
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
        write_private(path, text.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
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
        coverage: Coverage,
        summary: Option<serde_json::Value>,
    ) -> Report {
        let asset = self
            .asset
            .as_deref()
            .or(self.scope_asset.get().map(String::as_str));
        let id = identity::Identity::collect(asset, &self.asset_labels);
        let mut r = Report::new(scope, findings, coverage, summary, id, now());
        r.contacted = net::gate().contacted();
        if let Some(x) = redact::active() {
            x.report(&mut r);
        }
        r
    }

    /// Whether the output carries the report's identity and `--asset` leaves
    /// the asset to the command: only then is a scope's default worked out.
    fn wants_default_asset(&self) -> bool {
        self.asset.is_none() && !self.cbom && self.format() != Format::Table
    }

    /// Set the scope's default asset (`k8s`, single-target `probe`): `None`,
    /// or a value `--asset` wouldn't accept, leaves the hostname.
    fn default_asset(&self, asset: Option<String>) {
        if let Some(a) = asset.filter(|a| identity::parse_asset(a).is_ok()) {
            let _ = self.scope_asset.set(a);
        }
    }

    /// A report in a text format: JSON, Markdown or SARIF.
    fn render(&self, report: &Report) -> Result<String> {
        Ok(match self.format() {
            Format::Markdown => export::markdown(report),
            Format::Sarif => format!(
                "{}\n",
                serde_json::to_string_pretty(&export::sarif(report))?
            ),
            _ => format!("{}\n", serde_json::to_string_pretty(report)?),
        })
    }

    /// The HTML page for a report.
    fn html(&self, report: &Report, footer: &str, heal: bool) -> Result<String> {
        let local = matches!(report.scope.as_str(), "host" | "heal")
            && !matches!(&self.command, Some(Cmd::Heal { from: Some(_), .. }));
        let r = redact::active();
        let meta = html::Meta {
            // The command line names targets and files: withheld when redacting.
            command: match r {
                Some(_) => "pq-doctor … --redact (command line withheld)".to_string(),
                None => html::command_line(),
            },
            host: local.then(|| report.identity.asset.clone()),
            footer: match r {
                Some(r) => r.text(footer),
                None => footer.to_string(),
            },
            heal,
        };
        Ok(html::render(&serde_json::to_value(report)?, &meta))
    }
}

/// `--strict` and `--min-coverage`: for every command that judges something.
#[derive(Args, Clone, Default)]
struct Judge {
    /// Exit with status 2 if any row is not PQ ready, 3 if there was nothing to judge.
    #[arg(long)]
    strict: bool,

    /// Exit with status 2 if less than PERCENT of the judged rows are PQ ready (partly ready counts
    /// as not yet), 3 if there was nothing to judge. 0 to 100; works with or without --strict.
    #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    min_coverage: Option<u8>,
}

/// The table's extras and the CBOM: for every command that prints findings.
#[derive(Args, Clone, Default)]
struct Rows {
    /// Print a CycloneDX 1.6 CBOM (cryptography bill of materials) instead of a table.
    #[arg(long)]
    cbom: bool,

    /// Hide the detail column. With --fix: one line per action in the plan.
    #[arg(long)]
    brief: bool,

    /// After the table, print a step-by-step fix plan for every row that isn't PQ ready.
    #[arg(long)]
    fix: bool,
}

/// Probe etiquette: `probe` and `k8s`.
#[derive(Args, Clone, Default)]
struct Pace {
    /// At most N new connections per second (e.g. 10 or 10/s; 0.5 is one every two seconds),
    /// spaced evenly across all probes. Each target takes one or two connections. Default: no limit.
    #[arg(long, value_name = "N", value_parser = net::parse_rate)]
    rate: Option<f64>,
}

/// `--timeout`: for every command that connects somewhere.
#[derive(Args, Clone)]
struct Wait {
    /// Per-connection timeout in seconds.
    #[arg(long, default_value_t = 5)]
    timeout: u64,
}

/// Where the host audit looks: `scan` and `heal`.
#[derive(Args, Clone)]
struct Local {
    /// Local SSH port to probe.
    #[arg(long, default_value_t = 22)]
    ssh_port: u16,

    /// Local HTTPS port to probe.
    #[arg(long, default_value_t = 443)]
    https_port: u16,

    /// Read config files (Asterisk, FreeSWITCH, Kamailio) under this directory instead of /.
    #[arg(long, default_value = "/")]
    config_root: PathBuf,
}

/// `scan`'s options; also accepted with no command.
#[derive(Args, Clone)]
struct ScanArgs {
    #[command(flatten)]
    local: Local,

    /// Also check this host from the outside: connect to this public name the way clients do
    /// (DNS, CDN, load balancer) for HTTPS and SSH, and compare with the inside view (repeatable).
    #[arg(long = "domain")]
    domains: Vec<String>,

    #[command(flatten)]
    rows: Rows,

    #[command(flatten)]
    judge: Judge,

    #[command(flatten)]
    wait: Wait,
}

impl Cli {
    /// Take the options from the command they belong to. Scan options before
    /// the command (`pq-doctor --strict scan`) still count for `scan`; before
    /// any other command they are an error, as they would be after it.
    fn resolve(&mut self, m: &ArgMatches) -> Result<(), clap::Error> {
        let top = Self::command();
        let before: Vec<String> = top
            .get_arguments()
            .filter(|a| !a.is_global_set() && a.get_long().is_some())
            .filter(|a| m.value_source(a.get_id().as_str()) == Some(ValueSource::CommandLine))
            .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
            .collect();
        let scan = match (&self.command, m.subcommand()) {
            (None, _) => Some(self.scan.clone()),
            (Some(Cmd::Scan(s)), Some((_, sm))) => Some(merge_scan(&self.scan, s, sm)),
            (_, Some((name, _))) => {
                if let Some(flag) = before.first() {
                    return Err(top.clone().error(
                        ErrorKind::ArgumentConflict,
                        format!("{flag} is a `scan` option; `pq-doctor {name}` doesn't take it"),
                    ));
                }
                None
            }
            _ => None,
        };
        let (rows, judge, wait, local) = match (&self.command, &scan) {
            (_, Some(s)) => {
                self.domains = s.domains.clone();
                (Some(&s.rows), Some(&s.judge), Some(&s.wait), Some(&s.local))
            }
            (
                Some(
                    Cmd::Probe {
                        rows, judge, wait, ..
                    }
                    | Cmd::K8s {
                        rows, judge, wait, ..
                    }
                    | Cmd::Docker {
                        rows, judge, wait, ..
                    }
                    | Cmd::Pcap {
                        rows, judge, wait, ..
                    },
                ),
                _,
            ) => (Some(rows), Some(judge), Some(wait), None),
            (
                Some(Cmd::Push {
                    local,
                    domains,
                    wait,
                    ..
                }),
                _,
            ) => {
                self.domains = domains.clone();
                (None, None, Some(wait), Some(local))
            }
            (
                Some(
                    Cmd::Logs { rows, judge, .. }
                    | Cmd::App { rows, judge, .. }
                    | Cmd::Image { rows, judge, .. },
                ),
                _,
            ) => (Some(rows), Some(judge), None, None),
            (
                Some(Cmd::Heal {
                    local,
                    judge,
                    wait,
                    brief,
                    ..
                }),
                _,
            ) => {
                self.brief = *brief;
                (None, Some(judge), Some(wait), Some(local))
            }
            _ => (None, None, None, None),
        };
        if let Some(r) = rows {
            (self.cbom, self.brief, self.fix) = (r.cbom, r.brief, r.fix);
        }
        if let Some(j) = judge {
            self.strict = j.strict;
            self.min_coverage = j.min_coverage;
        }
        if let Some(w) = wait {
            self.timeout = w.timeout;
        }
        if let Some(l) = local {
            self.ssh_port = l.ssh_port;
            self.https_port = l.https_port;
            self.config_root = l.config_root.clone();
        }
        if matches!(self.command, Some(Cmd::Verify { .. })) && self.format() == Format::Html {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor verify` prints a table or JSON; --format html is not available for it",
            ));
        }
        if matches!(self.command, Some(Cmd::Push { .. }))
            && !matches!(self.format(), Format::Table | Format::Json)
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor push` prints one line or, with --json, what was delivered; it sends the JSON report whatever --format says",
            ));
        }
        if self.cbom && self.format() != Format::Table {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "--cbom is an output format of its own; drop --json/--format",
            ));
        }
        Ok(())
    }
}

/// `pq-doctor [scan options] scan [scan options]`: one set of options, the
/// ones after the command winning where both give a value.
fn merge_scan(top: &ScanArgs, sub: &ScanArgs, m: &ArgMatches) -> ScanArgs {
    let given = |id: &str| m.value_source(id) == Some(ValueSource::CommandLine);
    let pick = |id: &str| if given(id) { sub } else { top };
    ScanArgs {
        local: Local {
            ssh_port: pick("ssh_port").local.ssh_port,
            https_port: pick("https_port").local.https_port,
            config_root: pick("config_root").local.config_root.clone(),
        },
        domains: top.domains.iter().chain(&sub.domains).cloned().collect(),
        rows: Rows {
            cbom: top.rows.cbom || sub.rows.cbom,
            brief: top.rows.brief || sub.rows.brief,
            fix: top.rows.fix || sub.rows.fix,
        },
        judge: Judge {
            strict: top.judge.strict || sub.judge.strict,
            min_coverage: pick("min_coverage").judge.min_coverage,
        },
        wait: pick("timeout").wait.clone(),
    }
}

/// Print a command-line error and choose the exit status. `--help` and
/// `--version` print as usual and exit 0; every usage error exits 1, never
/// clap's 2, which is `--strict`'s "not post-quantum".
fn usage_error(e: clap::Error) -> ExitCode {
    let _ = e.print();
    if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
        return ExitCode::SUCCESS;
    }
    // An option that exists, on other commands: say which.
    if let Some(ContextValue::String(arg)) = e.get(ContextKind::InvalidArg) {
        let flag = arg.split('=').next().unwrap_or(arg);
        let long = flag.strip_prefix("--");
        let cmds: Vec<String> = Cli::command()
            .get_subcommands()
            .filter(|c| {
                c.get_arguments()
                    .any(|a| long.is_some() && a.get_long() == long)
            })
            .map(|c| c.get_name().to_string())
            .collect();
        if !cmds.is_empty() {
            eprintln!("{flag} applies to: {}", cmds.join(", "));
        }
    }
    ExitCode::from(1)
}

#[derive(Subcommand)]
enum Cmd {
    /// Audit this machine from the inside: TLS libraries, servers, SSH, outbound runtimes, databases, developer tools (the default)
    #[command(display_order = 1)]
    Scan(ScanArgs),
    /// Probe endpoints: host[:port], https://, tls://, ssh://, postgres://, mysql://, mssql://, oracle://, cockroach://, nats://, kafka://, amqps://, etcd://, vault://, smtp://, sips://, wss://, turns://, redis://, mongodb://, qdrant://, ...
    #[command(display_order = 3)]
    Probe {
        /// Endpoints, e.g. example.com, db.internal:5432, ssh://git.example.com, sips://pbx:5061
        targets: Vec<String>,
        /// Read more targets from a file: one per line, blank lines and # comments ignored.
        #[arg(long = "file", short = 'f')]
        files: Vec<PathBuf>,
        /// SNI to send instead of the target host name.
        #[arg(long)]
        sni: Option<String>,
        /// Probes to run at once.
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=1024))]
        parallel: u16,
        #[command(flatten)]
        pace: Pace,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Discover Services and Ingresses in a Kubernetes cluster and probe them (run as a pod).
    #[command(display_order = 6)]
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
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=1024))]
        parallel: u16,
        #[command(flatten)]
        pace: Pace,
        /// Read Services from `kubectl get svc -A -o json` output instead of the API.
        #[arg(long)]
        services_json: Option<PathBuf>,
        /// Read Ingresses from `kubectl get ingress -A -o json` output instead of the API.
        #[arg(long)]
        ingresses_json: Option<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Audit running Docker containers from the host: each one's TLS library, runtimes and services.
    #[command(display_order = 4)]
    Docker {
        /// Containers to audit (names or IDs). Default: every running container.
        containers: Vec<String>,
        /// Image to take the static Linux pq-doctor from.
        #[arg(long, default_value = concat!("ghcr.io/fakiolinho/pq-doctor:", env!("CARGO_PKG_VERSION")))]
        image: String,
        /// Use this static Linux pq-doctor binary instead of pulling the image.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Don't exec into containers: read each one's filesystem from the host (`docker export`,
        /// streamed, never written to disk) and judge its libraries and runtimes by version, as
        /// `image` does. No live handshakes inside; listening services aren't checked.
        #[arg(long, conflicts_with_all = ["binary", "image"])]
        no_exec: bool,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Audit a container image without running it: its OS, TLS libraries, runtimes and Go binaries, from its layers.
    #[command(display_order = 5)]
    Image {
        /// The image: a `docker save` or OCI archive (.tar, .tar.gz), an OCI layout directory, `-`
        /// for an archive on stdin, or a reference the local Docker daemon has (e.g. nginx:1.27;
        /// pulled only with --online).
        #[arg(value_name = "REF|FILE|-")]
        source: String,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
    },
    /// Print a step-by-step fix plan for this host (or for a saved --json report). Changes nothing.
    #[command(display_order = 2)]
    Heal {
        /// Heal a report saved with --json (from any command, any machine) instead of auditing this host.
        #[arg(long, conflicts_with_all = ["ssh_port", "https_port", "config_root", "timeout"])]
        from: Option<PathBuf>,
        /// One line per action in the plan: what to do, without the steps.
        #[arg(long)]
        brief: bool,
        #[command(flatten)]
        local: Local,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Count the key-exchange groups real connections negotiated (nginx $ssl_curve logs).
    #[command(display_order = 9)]
    Logs {
        /// Access-log files whose lines include the key-exchange group (nginx $ssl_curve)
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
    },
    /// Read TLS and SSH handshakes from packet captures (tcpdump, Wireshark): a verdict per connection, for any device.
    #[command(display_order = 7)]
    Pcap {
        /// Capture files: .pcap or .pcapng, e.g. from `tcpdump -w capture.pcap`
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Contact the named servers of connections that started before the capture (TLS handshakes, no data) to judge them.
        #[arg(long)]
        probe: bool,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Read a mobile app package (.apk, .aab, .ipa or an .app bundle): the TLS stacks it ships and whether they can offer ML-KEM.
    #[command(display_order = 8)]
    App {
        /// App packages: .apk, .aab, .ipa, or an .app directory (iOS or macOS)
        #[arg(required = true)]
        packages: Vec<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
    },
    /// Check a signed evidence pack offline (jackline-control-evidence-pack/1): its signature, its signer and every file in it.
    #[command(display_order = 10)]
    Verify {
        /// The evidence pack: a .zip with MANIFEST.json and MANIFEST.json.sig
        pack: PathBuf,
        /// The signer you expect: its base64 Ed25519 public key or its fingerprint (32 hex digits, colons optional).
        /// Without it the key inside the pack is used, and the output says so.
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key)]
        key: Option<String>,
    },
    /// Send this host's scan (or a saved --json report) to a fleet server that accepts pq-doctor JSON. Contacts only that URL (--online adds the scan's outbound checks); the token comes from PQ_DOCTOR_TOKEN.
    #[command(display_order = 11)]
    Push {
        /// The server's ingest URL, e.g. https://control.example/api/v1/reports. HTTPS only
        /// (http:// is accepted for a server on this machine, for testing).
        url: String,
        /// Send this saved --json report as it is instead of scanning (- reads stdin).
        #[arg(long, value_name = "FILE", conflicts_with_all = ["ssh_port", "https_port", "config_root", "domains"])]
        file: Option<PathBuf>,
        /// Also trust the CA certificates in this PEM file (a private CA). The Mozilla roots are
        /// always trusted; certificate checks can't be turned off.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        #[command(flatten)]
        local: Local,
        /// As for `scan`: also check this host from the outside (repeatable).
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[command(flatten)]
        wait: Wait,
    },
    /// Print a shell completion script: bash, zsh, fish, powershell or elvish (see the install docs for where it goes).
    #[command(display_order = 13)]
    Completions {
        /// The shell to complete for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the man page (roff), e.g. `pq-doctor man > pq-doctor.1`.
    #[command(display_order = 14)]
    Man,
    /// Serve a self-hosted trace endpoint over HTTPS for the outbound checks on an internal network (--trace-url). The only command that listens.
    #[command(display_order = 12)]
    TraceServer {
        /// Address and port to listen on. Only there: 127.0.0.1 keeps it on this machine.
        #[arg(long, default_value = "127.0.0.1:8443", value_name = "ADDR:PORT")]
        listen: std::net::SocketAddr,
        /// Certificate chain (PEM), e.g. from your internal CA. Without --cert and --key, a
        /// self-signed certificate is generated at start.
        #[arg(long, requires = "key", value_name = "FILE")]
        cert: Option<PathBuf>,
        /// The certificate's private key (PEM).
        #[arg(long, requires = "cert", value_name = "FILE")]
        key: Option<PathBuf>,
        /// Another DNS name or IP for the generated certificate (repeatable); it always covers
        /// localhost, 127.0.0.1, ::1 and the listen address.
        #[arg(long = "name", conflicts_with = "cert", value_name = "NAME")]
        names: Vec<String>,
        /// Write the generated certificate (PEM) to this file instead of printing it.
        #[arg(long, conflicts_with = "cert", value_name = "FILE")]
        cert_out: Option<PathBuf>,
    },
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
    emit_with(cli, scope, findings, footer, os, None, None)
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
    coverage: Option<Coverage>,
) -> Result<ExitCode> {
    heal::attach(&mut findings, os);
    if scope == "host" {
        report::assign_sections(&mut findings);
    }
    let redacted_footer;
    let (footer, summary) = match redact::active() {
        Some(r) => {
            r.findings(&mut findings);
            redacted_footer = r.text(footer);
            let summary = summary.map(|mut s| {
                s.lines = s.lines.iter().map(|l| r.text(l)).collect();
                r.json(&mut s.json);
                s
            });
            (redacted_footer.as_str(), summary)
        }
        None => (footer, summary),
    };
    let coverage = coverage.unwrap_or_else(|| Coverage::of(&findings));
    let code = exit_for(cli, &findings, &coverage);
    let out = if cli.cbom {
        let bom = cbom::build(&findings, scope, now() as i64, &cbom::serial());
        format!("{}\n", serde_json::to_string_pretty(&bom)?)
    } else {
        match cli.format() {
            Format::Json | Format::Markdown | Format::Sarif => {
                cli.render(&cli.report(scope, findings, coverage, summary.map(|s| s.json)))?
            }
            Format::Html => {
                let summary = summary.map(|s| s.json);
                cli.html(
                    &cli.report(scope, findings, coverage, summary),
                    footer,
                    false,
                )?
            }
            Format::Table => table(cli, scope, &findings, footer, os, summary.as_ref()),
        }
    };
    cli.deliver(&out)?;
    Ok(code)
}

/// The exit status for a command's findings: 0, or 2 when `--strict` finds
/// a row that is not post-quantum or coverage is under `--min-coverage`, and
/// 3 when either is given and no row has a verdict at all (nothing to judge:
/// an empty log, a capture without handshakes). The one place the exit
/// status of a finished audit is decided.
fn exit_for(cli: &Cli, findings: &[Finding], coverage: &Coverage) -> ExitCode {
    ExitCode::from(strict_status(
        cli.strict,
        cli.min_coverage,
        findings,
        coverage,
    ))
}

fn strict_status(
    strict: bool,
    min_coverage: Option<u8>,
    findings: &[Finding],
    coverage: &Coverage,
) -> u8 {
    if !strict && min_coverage.is_none() {
        0
    } else if strict && findings.iter().any(|f| f.status == Status::NotPq) {
        2
    } else if findings.iter().all(|f| f.status == Status::Info)
        || (min_coverage.is_some() && coverage.percent.is_none())
    {
        3
    } else if min_coverage.is_some_and(|m| coverage.below(m)) {
        2
    } else {
        0
    }
}

/// The command under the table that leads to the fix plan. No `sudo` on any
/// OS: pq-doctor needs no root; running as root only adds reads.
fn fix_hint(scope: &str, _os: &heal::Os) -> &'static str {
    match scope {
        "host" => "pq-doctor heal",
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
        out.push_str(&format!("\n{}\n", heal::render(findings, &st, cli.brief)));
    } else if findings.iter().any(|f| f.fix.is_some()) {
        out.push_str(&format!(
            "\n  {} {}\n",
            st.dim("Fix plan:"),
            st.code(fix_hint(scope, os))
        ));
    }
    out
}

/// `--plan`: describe the command, do nothing, exit 0.
fn print_plan(cli: &Cli) -> Result<ExitCode> {
    let ctx = plan::Ctx {
        online: cli.online,
        root: privs::is_root(),
        has_cap: &privs::has_capability,
        https_port: cli.https_port,
        ssh_port: cli.ssh_port,
        config_root: &cli.config_root,
        domains: &cli.domains,
        output: cli.output.as_deref(),
        format: if cli.cbom {
            "cbom"
        } else {
            cli.format().name()
        },
        gate: net::gate(),
    };
    let p = match &cli.command {
        None | Some(Cmd::Scan(_)) => plan::scan(&ctx, "scan"),
        Some(Cmd::Heal { from: None, .. }) => plan::scan(&ctx, "heal"),
        Some(Cmd::Heal { from: Some(f), .. }) => plan::files_only(&ctx, "heal --from", &[f]),
        Some(Cmd::Probe {
            targets,
            files,
            sni,
            parallel,
            pace,
            ..
        }) => {
            // The target lists are read to say what would be contacted.
            let mut all = targets.clone();
            for f in files {
                let text = std::fs::read_to_string(f)
                    .with_context(|| format!("reading {}", f.display()))?;
                all.extend(target::targets_from_list(&text));
            }
            let (mut ok, mut bad) = (Vec::new(), Vec::new());
            for t in &all {
                match target::parse_target(t) {
                    Ok(mut x) => {
                        x.sni = sni.clone();
                        ok.push(x);
                    }
                    Err(_) => bad.push(t.clone()),
                }
            }
            let files: Vec<&std::path::Path> = files.iter().map(PathBuf::as_path).collect();
            let mut p = plan::probe(&ctx, &files, &ok, &bad);
            p.outbound.push(plan::etiquette(pace.rate, *parallel));
            p
        }
        Some(Cmd::K8s {
            namespaces,
            exclude_namespaces,
            all_ports,
            no_ingresses,
            services_json,
            ingresses_json,
            parallel,
            pace,
            ..
        }) => {
            let files: Vec<&std::path::Path> = services_json
                .iter()
                .chain(ingresses_json.iter())
                .map(PathBuf::as_path)
                .collect();
            let mut p = if files.is_empty() {
                plan::k8s(&ctx, &files, None, *no_ingresses, *all_ports)
            } else {
                let filter = k8s::Filter {
                    namespaces: namespaces.clone(),
                    exclude_namespaces: exclude_namespaces.clone(),
                    all_ports: *all_ports,
                };
                let mut d = k8s::Discovery::default();
                let read = |p: &PathBuf| -> Result<serde_json::Value> {
                    let raw =
                        std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                    Ok(serde_json::from_slice(&raw)?)
                };
                if let Some(p) = services_json {
                    k8s::services(&read(p)?, &filter, &mut d);
                }
                if let (Some(p), false) = (ingresses_json, no_ingresses) {
                    k8s::ingresses(&read(p)?, &filter, &mut d);
                }
                plan::k8s(&ctx, &files, Some(&d.targets), *no_ingresses, *all_ports)
            };
            p.outbound.push(plan::etiquette(pace.rate, *parallel));
            p
        }
        Some(Cmd::Docker {
            containers,
            no_exec: true,
            ..
        }) => plan::docker_no_exec(&ctx, containers),
        Some(Cmd::Docker {
            containers,
            image,
            binary,
            ..
        }) => plan::docker(&ctx, containers, image, binary.as_deref()),
        Some(Cmd::Image { source, .. }) => plan::image(&ctx, &image::Source::parse(source)?),
        Some(Cmd::Logs { files, .. }) => plan::files_only(&ctx, "logs", &paths(files)),
        Some(Cmd::Pcap { files, probe, .. }) => {
            if *probe && cli.online {
                // The capture is read to list the servers it would contact.
                let targets = pcap::probe_targets(&pcap::scan(files)?);
                plan::pcap(&ctx, &paths(files), true, Some(&targets))
            } else {
                plan::pcap(&ctx, &paths(files), *probe, None)
            }
        }
        Some(Cmd::App { packages, .. }) => plan::files_only(&ctx, "app", &paths(packages)),
        Some(Cmd::Verify { pack, .. }) => plan::verify(&ctx, pack),
        Some(Cmd::Push { url, file, ca, .. }) => plan::push(
            &ctx,
            file.as_deref(),
            &push::Url::parse(url)?,
            ca.as_deref(),
            std::env::var_os(push::TOKEN_ENV).is_some_and(|t| !t.is_empty()),
        ),
        Some(Cmd::Completions { .. }) => plan::files_only(&ctx, "completions", &[]),
        Some(Cmd::Man) => plan::files_only(&ctx, "man", &[]),
        Some(Cmd::TraceServer {
            listen,
            cert,
            key,
            cert_out,
            ..
        }) => plan::trace_server(
            &ctx,
            listen,
            cert.as_deref(),
            key.as_deref(),
            cert_out.as_deref(),
        ),
    };
    let mut p = p;
    if !cli.cbom && cli.format() != Format::Table && !matches!(cli.command, Some(Cmd::Push { .. }))
    {
        plan::add_identity(&mut p);
    }
    // The plan itself always goes to stdout: --plan writes nothing.
    if cli.format() == Format::Json {
        println!("{}", serde_json::to_string_pretty(&p)?);
    } else {
        print!("{}", plan::render(&p));
    }
    Ok(ExitCode::SUCCESS)
}

fn paths(v: &[PathBuf]) -> Vec<&std::path::Path> {
    v.iter().map(PathBuf::as_path).collect()
}

/// Set once a command that may contact anything starts: the run then ends
/// with the contact line, error or not.
static CONTACT_LINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn main() -> ExitCode {
    let code = match real_main() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pq-doctor: {e:#}");
            ExitCode::from(1)
        }
    };
    if CONTACT_LINE.load(std::sync::atomic::Ordering::Relaxed) {
        let line = net::gate().contact_line();
        match redact::active() {
            Some(r) => eprintln!("{}", r.text(&line)),
            None => eprintln!("{line}"),
        }
    }
    code
}

/// The outbound rows' note under the table.
fn outbound_footer(online: bool) -> String {
    let g = net::gate();
    if g.outbound_allowed() && (online || !g.trace.is_default()) {
        format!("\nOutbound rows made one request each to {}.", g.trace.url)
    } else {
        format!(
            "\nOutbound rows are inferred from library versions; {}",
            match &g.airgap {
                Some(_) => "air-gapped, they can be tested against a trace server on this machine (--trace-url).".to_string(),
                None => format!(
                    "--online tests them (one HTTPS request each to {}).",
                    g.trace.host
                ),
            }
        )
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
    let matches = match cmd.try_get_matches() {
        Ok(m) => m,
        Err(e) => return Ok(usage_error(e)),
    };
    let mut cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => return Ok(usage_error(e)),
    };
    if let Err(e) = cli.resolve(&matches) {
        return Ok(usage_error(e));
    }
    let timeout = Duration::from_secs(cli.timeout.max(1));
    if cli.offline {
        use std::io::IsTerminal;
        if std::io::stderr().is_terminal() {
            eprintln!("pq-doctor: --offline is the default now (nothing leaves this machine without --online); the flag does nothing.");
        }
    }
    // The network policy for this run: machine-wide config, environment,
    // flags. --online under air-gap stops here.
    net::install(net::load(
        cli.airgapped,
        cli.online,
        cli.trace_url.as_deref(),
    )?);
    if cli.redact || cli.redact_key.is_some() {
        let key = cli.redact_key.clone().or_else(|| {
            std::env::var(redact::KEY_ENV)
                .ok()
                .filter(|k| !k.is_empty())
        });
        redact::install(redact::Redactor::new(key.as_deref()));
    }
    if cli.plan {
        return print_plan(&cli);
    }
    if !matches!(
        cli.command,
        Some(Cmd::Completions { .. } | Cmd::Man | Cmd::TraceServer { .. } | Cmd::Verify { .. })
    ) {
        CONTACT_LINE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    run(cli, timeout)
}

/// `scan`'s audit of this host (and `--domain`'s outside view): the rows and
/// the notes under the table. `push` sends the same rows.
fn scan_host(cli: &Cli, timeout: Duration) -> Result<(Vec<Finding>, String)> {
    let outside_view = net::Why::Target("--domain");
    net::refuse_targets(
        cli.domains
            .iter()
            .flat_map(|d| [(d.as_str(), 443), (d.as_str(), 22)]),
        outside_view,
    )?;
    let opts = host::Options {
        config_root: cli.config_root.clone(),
        offline: !cli.online,
        timeout,
        ssh_port: cli.ssh_port,
        https_port: cli.https_port,
    };
    let spin = progress::start("Checking this host", spin_color(cli.color));
    let mut findings = host::audit(&opts);
    if !cli.domains.is_empty() {
        net::set_purpose(outside_view);
        progress::step(format!("Checking {} from outside", cli.domains.join(", ")));
        let outside = outside::probe(&cli.domains, timeout);
        let compared = outside::compare(&findings, &outside);
        findings.extend(outside);
        findings.extend(compared);
    }
    drop(spin);
    let mut footer = FOOTER.to_string();
    if findings.iter().any(|f| f.check.starts_with("outbound")) {
        footer.push_str(&outbound_footer(cli.online));
    }
    if let Some(line) = privs::closing_line_here() {
        footer.push('\n');
        footer.push_str(&line);
    }
    Ok((findings, footer))
}

/// Run the command, after the network policy is in place.
fn run(cli: Cli, timeout: Duration) -> Result<ExitCode> {
    match &cli.command {
        Some(Cmd::TraceServer {
            listen,
            cert,
            key,
            names,
            cert_out,
        }) => {
            let opts = traceserver::Options {
                listen: *listen,
                cert: cert.clone(),
                key: key.clone(),
                names: names.clone(),
                cert_out: cert_out.clone(),
            };
            traceserver::run(&opts, |p, b| {
                write_private(p, b).with_context(|| format!("writing {}", p.display()))
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Completions { shell }) => {
            print_bytes(&shell::completions(Cli::command(), *shell))
        }
        Some(Cmd::Man) => print_bytes(&shell::man(Cli::command())?),
        Some(Cmd::Verify { pack, key }) => {
            let f =
                std::fs::File::open(pack).with_context(|| format!("reading {}", pack.display()))?;
            let v = verify::verify(std::io::BufReader::new(f), key.as_deref(), &verify::LIMITS)
                .with_context(|| format!("{} is not an evidence pack", pack.display()))?;
            let out = match cli.format() {
                Format::Json => {
                    #[derive(serde::Serialize)]
                    struct Out<'a> {
                        tool: &'static str,
                        version: &'static str,
                        pack: String,
                        #[serde(flatten)]
                        verdict: &'a verify::Verdict,
                    }
                    let o = Out {
                        tool: "pq-doctor",
                        version: env!("CARGO_PKG_VERSION"),
                        pack: pack.display().to_string(),
                        verdict: &v,
                    };
                    format!("{}\n", serde_json::to_string_pretty(&o)?)
                }
                _ => {
                    let mut st = ui::Style::detect(cli.color(), cli.style);
                    st.verbose = cli.verbose;
                    verify::render(&v, &pack.display().to_string(), &st)
                }
            };
            cli.deliver(&out)?;
            Ok(ExitCode::from(if v.verified { 0 } else { 2 }))
        }
        None | Some(Cmd::Scan(_)) => {
            let (findings, footer) = scan_host(&cli, timeout)?;
            emit(&cli, "host", findings, &footer, &heal::Os::detect())
        }
        Some(Cmd::Push { url, file, ca, .. }) => {
            let url = push::Url::parse(url)?;
            // The policy, the token and the CA before any scan or read.
            push::preflight(&url)?;
            let token = push::token()?;
            let cfg = push::tls_config(ca.as_deref())?;
            let report = match file {
                Some(f) => {
                    if cli.asset.is_some() || !cli.asset_labels.is_empty() {
                        anyhow::bail!(
                            "a saved report is sent as it is: give --asset and --asset-label when you save it, not to push --file"
                        );
                    }
                    if redact::active().is_some() {
                        anyhow::bail!(
                            "a saved report is sent as it is: give --redact when you save it, not to push --file"
                        );
                    }
                    push::read_file(f)?
                }
                None => {
                    let (mut findings, _) = scan_host(&cli, timeout)?;
                    heal::attach(&mut findings, &heal::Os::detect());
                    report::assign_sections(&mut findings);
                    if let Some(r) = redact::active() {
                        r.findings(&mut findings);
                    }
                    let coverage = Coverage::of(&findings);
                    let r = cli.report("host", findings, coverage, None);
                    push::Report {
                        asset: r.identity.asset.clone(),
                        json: serde_json::to_vec(&r)?,
                    }
                }
            };
            let done = push::push(
                &url,
                &cfg,
                &token,
                &report.json,
                timeout,
                &std::thread::sleep,
            )?;
            let out = if cli.format() == Format::Json {
                let o = serde_json::json!({
                    "status": done.outcome.name(),
                    "http_status": done.http_status,
                    "asset": report.asset,
                    "url_host": url.host,
                });
                format!("{}\n", serde_json::to_string_pretty(&o)?)
            } else {
                format!(
                    "Pushed {} to {} ({})\n",
                    report.asset,
                    url.host,
                    match done.outcome {
                        push::Outcome::Created => "created",
                        push::Outcome::Duplicate => "duplicate: already stored",
                    }
                )
            };
            cli.deliver(&out)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Probe {
            targets,
            files,
            sni,
            parallel,
            pace,
            ..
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
            let why = net::Why::Target("probe");
            net::refuse_targets(parsed.iter().map(|t| (t.host.as_str(), t.port)), why)?;
            net::set_purpose(why);
            cli.default_asset(identity::probe_asset(all.len(), &parsed));
            if let Some(r) = pace.rate {
                net::set_rate(r);
            }
            let spin = progress::start("Probing", spin_color(cli.color));
            findings.extend(target::probe_all(&parsed, timeout, usize::from(*parallel)));
            drop(spin);
            emit(&cli, "probe", findings, FOOTER, &heal::Os::Remote)
        }
        Some(Cmd::K8s {
            namespaces,
            exclude_namespaces,
            all_ports,
            no_ingresses,
            parallel,
            pace,
            services_json,
            ingresses_json,
            ..
        }) => {
            if let Some(r) = pace.rate {
                net::set_rate(r);
            }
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
            let mut scoped: Option<Vec<String>> = None;
            if services_json.is_none() && ingresses_json.is_none() {
                // The API server, before any token is read or name looked up.
                if let Ok(host) = std::env::var("KUBERNETES_SERVICE_HOST") {
                    let port = std::env::var("KUBERNETES_SERVICE_PORT")
                        .ok()
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(443);
                    net::refuse_targets(
                        [(host.as_str(), port)],
                        net::Why::Target("Kubernetes API"),
                    )?;
                }
                net::set_purpose(net::Why::Target("Kubernetes API"));
            }
            if services_json.is_some() || ingresses_json.is_some() {
                if let Some(p) = services_json {
                    k8s::services(&read(p)?, &filter, &mut d);
                }
                if let Some(p) = ingresses_json {
                    if !no_ingresses {
                        k8s::ingresses(&read(p)?, &filter, &mut d);
                    }
                }
                if cli.wants_default_asset() {
                    cli.default_asset(k8s::context_asset(k8s::current_context().as_deref()));
                }
            } else {
                let api = k8s::InCluster::from_env(timeout)?;
                let get = |p: &str| api.get(p);
                let own = k8s::own_namespace();
                let (reach, notes) =
                    k8s::discover(&get, &filter, own.as_deref(), *no_ingresses, &mut d)?;
                for n in &notes {
                    progress::note(n);
                }
                if let k8s::Reach::Namespaces(ns) = reach {
                    scoped = Some(ns);
                }
                if cli.wants_default_asset() {
                    // Namespace-scoped RBAC can't read kube-system: don't ask.
                    let (asset, note) = match &scoped {
                        Some(_) => {
                            let api_addr = api.api();
                            let note = format!(
                                "pq-doctor: namespace-scoped, so the report's asset is the API server address {api_addr}; pass --asset to name the cluster."
                            );
                            (api_addr, Some(note))
                        }
                        None => api.cluster_asset(),
                    };
                    if let Some(n) = note {
                        progress::note(&n);
                    }
                    cli.default_asset(Some(asset));
                }
            }
            let why = net::Why::Target("k8s");
            net::refuse_targets(d.targets.iter().map(|t| (t.host.as_str(), t.port)), why)?;
            net::set_purpose(why);
            let spin = progress::start("Probing", spin_color(cli.color));
            let findings = target::probe_all(&d.targets, timeout, usize::from(*parallel));
            drop(spin);
            let mut footer = FOOTER.to_string();
            if let Some(ns) = &scoped {
                footer.push_str(&format!(
                    "\nNamespace-scoped: listing Services cluster-wide was refused (403), so only {} {} listed.",
                    ns.join(", "),
                    if ns.len() == 1 { "was" } else { "were" }
                ));
            }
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
            no_exec: true,
            ..
        }) => {
            let spin = progress::start("Looking for containers", spin_color(cli.color));
            let findings = docker::audit_no_exec(containers);
            drop(spin);
            let footer = format!(
                "{FOOTER}\n{}",
                "--no-exec: each container's filesystem was read from the host (docker export); nothing ran inside it. \
                 Rows are inferred from library and runtime versions: no handshakes inside, and listening services aren't checked."
            );
            emit(&cli, "docker", findings?, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Image { source, .. }) => {
            let src = image::Source::parse(source)?;
            let spin = progress::start("Reading the image", spin_color(cli.color));
            let img = image::load(&src, cli.online, image::LIMITS);
            drop(spin);
            let img = img?;
            if cli.wants_default_asset() {
                cli.default_asset(src.asset(&img.meta));
            }
            let (findings, notes) = image::findings(&img);
            let footer = format!("{FOOTER}\n{notes}");
            emit(&cli, "image", findings, &footer, &image::os(&img))
        }
        Some(Cmd::Docker {
            containers,
            image,
            binary,
            ..
        }) => {
            let opts = docker::Options {
                containers: containers.clone(),
                offline: !cli.online,
                timeout_secs: cli.timeout.max(1),
                image: image.clone(),
                binary: binary.clone(),
            };
            let spin = progress::start("Looking for containers", spin_color(cli.color));
            let findings = docker::audit(&opts);
            drop(spin);
            emit(&cli, "docker", findings?, FOOTER, &heal::Os::Remote)
        }
        Some(Cmd::Heal { from, .. }) => {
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
                        offline: !cli.online,
                        timeout,
                        ssh_port: cli.ssh_port,
                        https_port: cli.https_port,
                    };
                    let _spin = progress::start("Checking this host", spin_color(cli.color));
                    (host::audit(&opts), heal::Os::detect())
                }
            };
            heal::attach(&mut findings, &os);
            if let Some(r) = redact::active() {
                r.findings(&mut findings);
            }
            let coverage = Coverage::of(&findings);
            let code = exit_for(&cli, &findings, &coverage);
            let out = match cli.format() {
                Format::Markdown | Format::Sarif => {
                    cli.render(&cli.report("heal", findings, coverage, None))?
                }
                Format::Json => {
                    // The report as every command prints it, plus the plan's
                    // actions (ranked, grouped) as a field of their own.
                    #[derive(serde::Serialize)]
                    struct HealReport {
                        #[serde(flatten)]
                        report: Report,
                        actions: Vec<heal::Action>,
                    }
                    let actions = heal::plan(&findings);
                    let r = HealReport {
                        report: cli.report("heal", findings, coverage, None),
                        actions,
                    };
                    format!("{}\n", serde_json::to_string_pretty(&r)?)
                }
                Format::Html => {
                    let mut footer = FOOTER.to_string();
                    if from.is_none() && net::gate().outbound_allowed() {
                        footer.push_str(&outbound_footer(cli.online));
                    }
                    cli.html(&cli.report("heal", findings, coverage, None), &footer, true)?
                }
                Format::Table => {
                    let st = ui::Style::detect(cli.color(), cli.style);
                    format!(
                        "{}{}",
                        ui::heal_header(&findings, &coverage, &st),
                        heal::render(&findings, &st, cli.brief)
                    )
                }
            };
            cli.deliver(&out)?;
            Ok(code)
        }
        Some(Cmd::Logs { files, .. }) => {
            let spin = progress::start("Reading the logs", spin_color(cli.color));
            let stats = logs::scan(files);
            drop(spin);
            let stats = stats?;
            let mut findings = Vec::new();
            if let Some(pct) = stats.pq_percent() {
                findings.push(Finding::new(
                    "Post-quantum share",
                    if stats.pq == stats.with_group {
                        Status::Pq
                    } else if stats.pq > 0 {
                        Status::Partial
                    } else {
                        Status::NotPq
                    },
                    format!("{pct:.1}% of {} TLS connections", stats.with_group),
                ));
                for (g, n) in &stats.groups {
                    let pq = tls::is_pq_group(g);
                    findings.push(Finding::new(
                        format!("  {g}"),
                        if pq { Status::Pq } else { Status::NotPq },
                        format!("{n} connections"),
                    ));
                }
            }
            // Coverage here counts connections, not rows: the share of
            // handshakes that negotiated a post-quantum group.
            let coverage = stats.coverage();
            if findings.is_empty() && cli.format() == Format::Table {
                println!(
                    "Read {} lines but found no key-exchange group in them.\n{}",
                    stats.lines,
                    logs::NGINX_HINT
                );
                return Ok(exit_for(&cli, &findings, &coverage));
            }
            // The counts behind the rows, as `summary` in the report.
            let summary = Summary {
                lines: Vec::new(),
                json: serde_json::to_value(&stats)?,
            };
            emit_with(
                &cli,
                "logs",
                findings,
                "",
                &heal::Os::Remote,
                Some(summary),
                Some(coverage),
            )
        }
        Some(Cmd::Pcap { files, probe, .. }) => {
            if let (true, Some(src)) = (*probe, &net::gate().airgap) {
                anyhow::bail!(
                    "air-gapped by {src}: pcap --probe would contact the servers named in the capture; refused. \
                     Without --probe, pcap reads the capture and contacts nothing."
                );
            }
            net::set_purpose(net::Why::Target("pcap --probe"));
            if *probe && !cli.online {
                anyhow::bail!(
                    "pcap --probe contacts the servers named in the capture (TLS handshakes on their ports, usually 443/tcp); \
                     add --online to allow it. Nothing leaves this machine without --online."
                );
            }
            let spin = progress::start("Reading the capture", spin_color(cli.color));
            let analysis = pcap::scan(files);
            drop(spin);
            let mut analysis = analysis?;
            let targets = pcap::probe_targets(&analysis);
            if *probe && cli.online && !targets.is_empty() {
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
                None,
            )
        }
        Some(Cmd::App { packages, .. }) => {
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
    fn fix_hint_never_uses_sudo() {
        for os in [
            heal::Os::Mac,
            heal::Os::Other("windows".into()),
            heal::Os::Ubuntu(24, 4),
            heal::Os::RhelLike(9),
            heal::Os::Other("linux".into()),
        ] {
            assert_eq!(fix_hint("host", &os), "pq-doctor heal");
        }
        assert_eq!(fix_hint("probe", &heal::Os::Remote), "add --fix");
    }

    #[cfg(unix)]
    #[test]
    fn output_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pqd-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let cli = Cli::try_parse_from(["pq-doctor", "-o", path.to_str().unwrap()]).unwrap();
        cli.deliver("first, longer content\n").unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        // An existing, wider file is truncated and tightened.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        cli.deliver("short\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "short\n");
        assert_eq!(mode(&path), 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
