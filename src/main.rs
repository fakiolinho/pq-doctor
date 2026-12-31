//! pq-doctor: is this host post-quantum, layer by layer?

mod apache;
mod app;
mod assessor;
mod attestation;
mod blockchain;
mod bundle;
mod cbom;
mod cert;
mod cloud;
mod cluster;
mod code;
mod code_cloud;
mod code_crypto;
mod code_data;
mod code_deploy;
mod code_mtls;
mod code_sign;
mod code_ssh;
mod diff;
mod docker;
mod ecs;
mod export;
mod exposure;
mod fleet;
mod heal;
mod host;
mod html;
mod http;
mod identity;
mod ike;
mod image;
mod index_query;
mod java;
mod jsoncheck;
mod k8s;
mod keys;
mod live;
mod logs;
mod mcp;
mod mesh;
mod net;
#[path = "nist_cli.rs"]
mod nist;
mod nomad;
mod openssl;
mod otlp;
mod outside;
mod par;
pub use pq_doctor::parser;
mod pcap;
mod plan;
mod policy;
mod privs;
mod profile;
mod progress;
mod prometheus;
mod push;
mod quic;
mod redact;
mod report;
mod services;
mod shell;
mod sign;
mod signatures;
mod ssh;
mod swarm;
mod target;
mod telephony;
mod tls;
mod traceserver;
mod transparency;
mod ui;
mod verify;
mod version;
mod version_table;
mod vpn;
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
                  lets `docker` pull its image, `ecs` run the aws CLI and `cloud` run the aws, gcloud or az CLI. `probe`, `k8s`, `swarm`, `nomad`,\n\
                  `mesh`, `docker` and --domain contact only the targets you name or the cluster/daemon/API lists. pq-doctor never listens on a port,\n\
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
    /// (summary and table, for issues and PRs), sarif (SARIF 2.1.0, for GitHub code scanning) or
    /// prometheus (Prometheus text exposition for a textfile collector).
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

    /// Append a compact Markdown summary to FILE (GitHub Actions:
    /// $GITHUB_STEP_SUMMARY). The table or chosen format still prints as usual.
    #[arg(long, global = true, value_name = "FILE")]
    github_summary: Option<PathBuf>,

    /// Emit GitHub Actions workflow annotations on stderr: inline file/line
    /// annotations for `code` findings, job-level errors/warnings for other rows.
    #[arg(long, global = true)]
    github_annotations: bool,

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
    /// TLS handshake with gh's API hosts); `docker` may pull its image; `ecs` may run the aws CLI; `cloud` may run
    /// the aws, gcloud or az CLI. Off: rows are
    /// inferred from versions.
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
    /// --ingresses-json / --gateways-json); for `probe` with one target, that host:port.
    #[arg(long, global = true, value_name = "NAME", value_parser = identity::parse_asset)]
    asset: Option<String>,

    /// Add a label to reports' `labels` object, e.g. env=prod (repeatable). Keys: 1 to 63 of
    /// A-Z a-z 0-9 _ . -; values: up to 256 characters, no control characters.
    #[arg(long = "asset-label", global = true, value_name = "KEY=VALUE", value_parser = identity::parse_label)]
    asset_labels: Vec<(String, String)>,

    /// Set the report's `supplier` label (same as --asset-label supplier=NAME).
    #[arg(long, global = true, value_name = "NAME", value_parser = identity::parse_label_value)]
    supplier: Option<String>,

    /// Set the report's `owner` label (same as --asset-label owner=NAME).
    #[arg(long, global = true, value_name = "NAME", value_parser = identity::parse_label_value)]
    owner: Option<String>,

    /// Set the report's `environment` label (same as --asset-label environment=NAME).
    #[arg(long, global = true, value_name = "NAME", value_parser = identity::parse_label_value)]
    environment: Option<String>,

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

    /// Sign JSON report output (and `push`) with this Ed25519 PKCS#8 private key (PEM or DER).
    /// The signature is stored in the report's `signature` field; verify with `verify-report`.
    #[arg(long, global = true, value_name = "FILE")]
    sign_key: Option<PathBuf>,

    /// Optional ML-DSA-65 PKCS#8 private key (PEM or DER) to add a post-quantum co-signature to
    /// reports signed with --sign-key.
    #[arg(long, global = true, value_name = "FILE", requires = "sign_key")]
    sign_pq_key: Option<PathBuf>,

    /// Judge NIST catalog tiers as of this date (YYYY-MM-DD); default today UTC. Used by --profile nist and available to every command.
    #[arg(long, global = true, value_name = "YYYY-MM-DD")]
    as_of: Option<String>,

    /// Load a newer NIST catalog JSON instead of the vendored one; validated against the catalog schema and refused on failure.
    #[arg(long, global = true, value_name = "FILE")]
    nist_catalog: Option<PathBuf>,

    /// Enumerate TLS key-exchange groups with one independent handshake per group
    /// (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024) plus a
    /// separate TLS 1.2 handshake. Records group_probes evidence; slower than the default scan.
    #[arg(long, global = true)]
    enumerate_groups: bool,

    /// Export metrics to this OTLP/HTTP JSON endpoint (e.g. http://localhost:4318; /v1/metrics
    /// is appended). Also read OTEL_EXPORTER_OTLP_METRICS_ENDPOINT / OTEL_EXPORTER_OTLP_ENDPOINT.
    /// Tokens and extra headers come from environment variables only.
    #[arg(long, global = true, value_name = "URL")]
    otel_endpoint: Option<String>,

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
    #[arg(skip)]
    allow_unreachable: bool,
    #[arg(skip)]
    strict_partial: bool,
    #[arg(skip)]
    declared_targets: Vec<DeclaredTarget>,
    #[arg(skip)]
    profile: profile::Profile,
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
    /// The scope's labels (`cloud`), under the --asset-label ones.
    #[arg(skip)]
    scope_labels: std::cell::OnceCell<Vec<(String, String)>>,
    #[arg(skip)]
    domains: Vec<String>,
}

/// Append a Markdown block to `$GITHUB_STEP_SUMMARY`, separated from any
/// previous step's summary by a blank line.
fn append_step_summary(path: &std::path::Path, text: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening GitHub step summary {}", path.display()))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > 0 {
        f.write_all(b"\n")?;
    }
    f.write_all(text.as_bytes())
        .with_context(|| format!("writing GitHub step summary {}", path.display()))?;
    Ok(())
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
    /// Prometheus text exposition for a textfile collector or scrape (no listener)
    Prometheus,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Table => "table",
            Format::Json => "json",
            Format::Html => "html",
            Format::Markdown => "markdown",
            Format::Sarif => "sarif",
            Format::Prometheus => "prometheus",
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

    fn sign_value(&self, v: &mut serde_json::Value) -> Result<()> {
        if let Some(key) = &self.sign_key {
            sign::sign_report(v, key, self.sign_pq_key.as_deref())?;
        }
        Ok(())
    }

    /// Serialize JSON, signing it first when --sign-key was given.
    fn json<T: serde::Serialize>(&self, value: &T) -> Result<String> {
        if self.sign_key.is_none() {
            return Ok(format!("{}\n", serde_json::to_string_pretty(value)?));
        }
        let mut v = serde_json::to_value(value)?;
        self.sign_value(&mut v)?;
        Ok(format!("{}\n", serde_json::to_string_pretty(&v)?))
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
        let mut overridden: Vec<&str> = self.asset_labels.iter().map(|(k, _)| k.as_str()).collect();
        if self.supplier.is_some() {
            overridden.push("supplier");
        }
        if self.owner.is_some() {
            overridden.push("owner");
        }
        if self.environment.is_some() {
            overridden.push("environment");
        }
        let mut labels: Vec<(String, String)> = self
            .scope_labels
            .get()
            .map(|l| {
                l.iter()
                    .filter(|(k, _)| !overridden.contains(&k.as_str()))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for (key, value) in [
            ("supplier", &self.supplier),
            ("owner", &self.owner),
            ("environment", &self.environment),
        ] {
            if let Some(v) = value {
                labels.push((key.to_string(), v.clone()));
            }
        }
        labels.extend(self.asset_labels.iter().cloned());
        let id = identity::Identity::collect(asset, &labels);
        let mut r = Report::new(scope, findings, coverage, summary, id, now());
        if gate_requested(self) {
            r.gate = Some(gate_for_cli(self, &r.findings, &r.coverage));
        }
        r.contacted = net::gate().contacted();
        if let Some(x) = redact::active() {
            x.report(&mut r);
        }
        r
    }

    /// Whether the output carries the report's identity and `--asset` leaves
    /// the asset to the command: only then is a scope's default worked out.
    fn wants_default_asset(&self) -> bool {
        self.asset.is_none()
            && !self.cbom
            && (self.format() != Format::Table
                || self.github_summary.is_some()
                || self.github_annotations)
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
            Format::Prometheus => prometheus::report(report),
            _ => self.json(report)?,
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
            fleet: None,
        };
        Ok(html::render(&serde_json::to_value(report)?, &meta))
    }
}

/// One endpoint the user declared with `--target`, a probe argument or a file.
#[derive(Debug, Clone, Default)]
struct DeclaredTarget {
    /// User-facing host:port or raw target text.
    name: String,
    /// Finding layer produced for it.
    layer: String,
}

/// `--strict` and `--min-coverage`: for every command that judges something.
#[derive(Args, Clone, Default)]
struct Judge {
    /// Exit with status 2 if any row is not PQ ready, 3 if nothing was judged or a declared target
    /// could not be tested (unless --allow-unreachable).
    #[arg(long)]
    strict: bool,

    /// Exit with status 2 if less than PERCENT of the judged rows are PQ ready (partly ready counts
    /// as not yet), 3 if nothing was judged or a declared target could not be tested (unless
    /// --allow-unreachable). 0 to 100; works with or without --strict.
    #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    min_coverage: Option<u8>,

    /// Let a declared target that could not be tested pass --strict/--min-coverage instead of exit 3.
    #[arg(long)]
    allow_unreachable: bool,

    /// Like --strict, but partly ready rows also fail with exit 2.
    #[arg(long)]
    strict_partial: bool,

    /// What PQ ready means: pq (any ML-KEM key exchange), cnsa2 (CNSA 2.0 key establishment,
    /// strictly: TLS servers must select pure ML-KEM-1024, SSH servers list mlkem1024-sha384
    /// first, IKEv2 uses ECP-384 plus ML-KEM-1024; everything else is not ready), or fips
    /// (final FIPS 203 ML-KEM only, evidenced by a handshake or explicit configuration; does not
    /// verify CMVP validation or a FIPS provider). cnsa2 adds up to two TLS handshakes per target.
    #[arg(long, value_enum, value_name = "PROFILE", default_value = "pq")]
    profile: profile::Profile,
}

/// `merge`'s `--strict` and `--min-coverage`: a fleet keeps each report's
/// verdicts, so there is no `--profile` to apply.
#[derive(Args, Clone, Default)]
struct MergeJudge {
    /// Exit with status 2 if any row is not PQ ready, 3 if nothing was judged.
    #[arg(long)]
    strict: bool,

    /// Exit with status 2 if less than PERCENT of the judged rows are PQ ready (partly ready counts
    /// as not yet), 3 if nothing was judged. 0 to 100; works with or without --strict.
    #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    min_coverage: Option<u8>,

    /// Accepted for symmetry with the other gates; merge has no declared target probes.
    #[arg(long)]
    allow_unreachable: bool,

    /// Like --strict, but partly ready rows also fail with exit 2.
    #[arg(long)]
    strict_partial: bool,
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
                    | Cmd::Cluster {
                        rows, judge, wait, ..
                    }
                    | Cmd::Swarm {
                        rows, judge, wait, ..
                    }
                    | Cmd::Nomad {
                        rows, judge, wait, ..
                    }
                    | Cmd::Ecs {
                        rows, judge, wait, ..
                    }
                    | Cmd::Mesh {
                        rows, judge, wait, ..
                    }
                    | Cmd::Cloud {
                        rows, judge, wait, ..
                    }
                    | Cmd::Docker {
                        rows, judge, wait, ..
                    }
                    | Cmd::Pcap {
                        rows, judge, wait, ..
                    }
                    | Cmd::Audit {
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
            (Some(Cmd::PushAttestation { wait, .. }), _) => (None, None, Some(wait), None),
            (Some(Cmd::Http { .. }), _) => (None, None, None, None),
            (
                Some(
                    Cmd::Logs { rows, judge, .. }
                    | Cmd::App { rows, judge, .. }
                    | Cmd::Image { rows, judge, .. },
                ),
                _,
            ) => (Some(rows), Some(judge), None, None),
            (Some(Cmd::Bundle { judge, wait, .. } | Cmd::Attest { judge, wait, .. }), _) => {
                (None, Some(judge), Some(wait), None)
            }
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
            (Some(Cmd::Merge { judge, cbom, .. }), _) => {
                self.cbom = *cbom;
                self.strict = judge.strict;
                self.min_coverage = judge.min_coverage;
                self.allow_unreachable = judge.allow_unreachable;
                self.strict_partial = judge.strict_partial;
                (None, None, None, None)
            }
            (
                Some(Cmd::Code {
                    rows,
                    judge,
                    profile,
                    ..
                }),
                _,
            ) => {
                self.cbom = rows.cbom;
                self.brief = rows.brief;
                self.fix = rows.fix;
                self.strict = judge.strict;
                self.min_coverage = judge.min_coverage;
                self.allow_unreachable = judge.allow_unreachable;
                self.strict_partial = judge.strict_partial;
                self.profile = *profile;
                (None, None, None, None)
            }
            (
                Some(Cmd::Keys {
                    rows,
                    judge,
                    profile,
                    ..
                }),
                _,
            ) => {
                self.cbom = rows.cbom;
                self.brief = rows.brief;
                self.fix = rows.fix;
                self.strict = judge.strict;
                self.min_coverage = judge.min_coverage;
                self.allow_unreachable = judge.allow_unreachable;
                self.strict_partial = judge.strict_partial;
                self.profile = *profile;
                (None, None, None, None)
            }
            (
                Some(Cmd::Blockchain {
                    rows,
                    judge,
                    profile,
                    ..
                }),
                _,
            ) => {
                self.cbom = rows.cbom;
                self.brief = rows.brief;
                self.fix = rows.fix;
                self.strict = judge.strict;
                self.min_coverage = judge.min_coverage;
                self.allow_unreachable = judge.allow_unreachable;
                self.strict_partial = judge.strict_partial;
                self.profile = *profile;
                (None, None, None, None)
            }
            (
                Some(Cmd::Signatures {
                    rows,
                    judge,
                    wait,
                    profile,
                    ..
                }),
                _,
            ) => {
                self.cbom = rows.cbom;
                self.brief = rows.brief;
                self.fix = rows.fix;
                self.strict = judge.strict;
                self.min_coverage = judge.min_coverage;
                self.allow_unreachable = judge.allow_unreachable;
                self.strict_partial = judge.strict_partial;
                self.profile = *profile;
                self.timeout = wait.timeout;
                (None, None, None, None)
            }
            _ => (None, None, None, None),
        };
        if let Some(r) = rows {
            (self.cbom, self.brief, self.fix) = (r.cbom, r.brief, r.fix);
        }
        if let Some(j) = judge {
            self.strict = j.strict;
            self.min_coverage = j.min_coverage;
            self.allow_unreachable = j.allow_unreachable;
            self.strict_partial = j.strict_partial;
            self.profile = j.profile;
        }
        if let Some(w) = wait {
            self.timeout = w.timeout;
        }
        if let Some(l) = local {
            self.ssh_port = l.ssh_port;
            self.https_port = l.https_port;
            self.config_root = l.config_root.clone();
        }
        if matches!(
            self.command,
            Some(Cmd::Verify { .. } | Cmd::VerifyReport { .. })
        ) && matches!(self.format(), Format::Html | Format::Prometheus)
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor verify` and `verify-report` print a table or JSON; --format html/prometheus is not available",
            ));
        }
        if matches!(self.command, Some(Cmd::Diff { .. }))
            && !matches!(
                self.format(),
                Format::Table | Format::Json | Format::Markdown | Format::Prometheus
            )
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor diff` prints a table, JSON, Markdown or Prometheus; --format html/sarif is not available for it",
            ));
        }
        if matches!(
            self.command,
            Some(Cmd::Push { .. } | Cmd::PushAttestation { .. })
        ) && !matches!(self.format(), Format::Table | Format::Json)
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor push` and `push-attestation` print one line or, with --json, what was delivered; --format html/markdown/sarif/prometheus is not available for them",
            ));
        }
        if self.cbom && self.format() != Format::Table {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "--cbom is an output format of its own; drop --json/--format",
            ));
        }
        if matches!(self.command, Some(Cmd::Http { .. }))
            && !matches!(self.format(), Format::Table | Format::Json)
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor http` prints the response body or, with --json, a JSON result; --format html/markdown/sarif/prometheus is not available for it",
            ));
        }
        if matches!(self.command, Some(Cmd::Keys { .. }))
            && matches!(
                self.profile,
                profile::Profile::Cnsa2 | profile::Profile::Fips
            )
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor keys` grades certificate and SSH key algorithms directly; --profile cnsa2 or fips is not applicable",
            ));
        }
        if matches!(self.command, Some(Cmd::Blockchain { .. }))
            && matches!(
                self.profile,
                profile::Profile::Cnsa2 | profile::Profile::Fips
            )
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor blockchain` grades signature algorithms directly; --profile cnsa2 or fips is not applicable",
            ));
        }
        if matches!(self.command, Some(Cmd::Signatures { .. }))
            && matches!(
                self.profile,
                profile::Profile::Cnsa2 | profile::Profile::Fips
            )
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor signatures` grades live certificate and handshake algorithms directly; --profile cnsa2 or fips is not applicable",
            ));
        }
        if matches!(self.command, Some(Cmd::Code { .. }))
            && matches!(
                self.profile,
                profile::Profile::Cnsa2 | profile::Profile::Fips
            )
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor code` grades source crypto use directly; --profile cnsa2 or fips is not applicable (use --profile nist for the NIST classical tier)",
            ));
        }
        if self.as_of.is_some() && self.profile != profile::Profile::Nist {
            return Err(top
                .clone()
                .error(ErrorKind::ArgumentConflict, "--as-of needs --profile nist"));
        }
        if self.nist_catalog.is_some() && self.profile != profile::Profile::Nist {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "--nist-catalog needs --profile nist",
            ));
        }
        if matches!(self.command, Some(Cmd::Mcp))
            && (self.plan
                || self.output.is_some()
                || self.json
                || self.format() != Format::Table
                || self.cbom)
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor mcp` speaks MCP over stdin/stdout; it takes no --json, --format, --output, --plan or --cbom flags",
            ));
        }
        let signed_artifact = matches!(
            &self.command,
            Some(
                Cmd::Bundle { .. }
                    | Cmd::Attest { .. }
                    | Cmd::Countersign { .. }
                    | Cmd::Transparency { .. }
            )
        );
        if signed_artifact && !self.plan {
            let (name, output_hint, needs_pq) = match &self.command {
                Some(Cmd::Bundle { .. }) => ("bundle", "FILE.zip", false),
                Some(Cmd::Attest { .. }) => ("attest", "FILE.zip", true),
                Some(Cmd::Countersign { .. }) => ("countersign", "FILE.zip", true),
                _ => ("transparency", "FILE.json", true),
            };
            if self.format() != Format::Table || self.json {
                return Err(top.clone().error(
                    ErrorKind::ArgumentConflict,
                    format!("`pq-doctor {name}` writes a signed artifact; use -o {output_hint} without --json/--format/--cbom"),
                ));
            }
            if self.output.is_none() {
                return Err(top.clone().error(
                    ErrorKind::MissingRequiredArgument,
                    format!("`pq-doctor {name}` needs -o/--output {output_hint}"),
                ));
            }
            if self.sign_key.is_none() {
                return Err(top.clone().error(
                    ErrorKind::MissingRequiredArgument,
                    format!(
                        "`pq-doctor {name}` needs --sign-key FILE (Ed25519 PKCS#8 private key)"
                    ),
                ));
            }
            if needs_pq && self.sign_pq_key.is_none() {
                return Err(top.clone().error(
                    ErrorKind::MissingRequiredArgument,
                    format!("`pq-doctor {name}` needs --sign-pq-key FILE (ML-DSA-65 PKCS#8 private key) so the artifact carries a post-quantum signature"),
                ));
            }
        }
        if matches!(self.command, Some(Cmd::Code { diff: true, .. }))
            && (self.format() != Format::Table || self.cbom)
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "`pq-doctor code --diff` prints a unified diff; use table output without --cbom",
            ));
        }
        if self.sign_key.is_some() {
            let push = matches!(self.command, Some(Cmd::Push { .. }));
            let bundle_cmd = matches!(
                self.command,
                Some(
                    Cmd::Bundle { .. }
                        | Cmd::Attest { .. }
                        | Cmd::Countersign { .. }
                        | Cmd::Transparency { .. }
                )
            );
            let no_report = matches!(
                self.command,
                Some(
                    Cmd::Verify { .. }
                        | Cmd::VerifyReport { .. }
                        | Cmd::Completions { .. }
                        | Cmd::Man
                        | Cmd::TraceServer { .. }
                        | Cmd::Http { .. }
                )
            );
            if no_report || self.cbom || (!push && !bundle_cmd && self.format() != Format::Json) {
                return Err(top.clone().error(
                    ErrorKind::ArgumentConflict,
                    "--sign-key signs JSON reports, `push`, `bundle`, `attest`, `countersign` or `transparency`; use --json (or --format json), `push`, or `-o FILE` with those commands",
                ));
            }
        }
        if self.otel_endpoint.is_some()
            && matches!(
                self.command,
                Some(
                    Cmd::Verify { .. }
                        | Cmd::VerifyReport { .. }
                        | Cmd::Push { .. }
                        | Cmd::PushAttestation { .. }
                        | Cmd::Bundle { .. }
                        | Cmd::Attest { .. }
                        | Cmd::Countersign { .. }
                        | Cmd::Transparency { .. }
                        | Cmd::Completions { .. }
                        | Cmd::Man
                        | Cmd::TraceServer { .. }
                )
            )
        {
            return Err(top.clone().error(
                ErrorKind::ArgumentConflict,
                "--otel-endpoint exports metrics for report commands, merge and diff",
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
            allow_unreachable: top.judge.allow_unreachable || sub.judge.allow_unreachable,
            strict_partial: top.judge.strict_partial || sub.judge.strict_partial,
            profile: pick("profile").judge.profile,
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
    /// Query the Post-Quantum Index dataset for a product version (measured verdict, evidence and receipt)
    #[command(display_order = 0)]
    Index {
        /// Product id or name, e.g. nginx, python, postgresql
        product: String,
        /// Version line, e.g. 1.31 (defaults to the newest measured line)
        version: Option<String>,
        /// URL or local path of the compact v1 index JSON
        #[arg(
            long,
            default_value = "https://postquantumindex.org/data/v1/index.json"
        )]
        source: String,
        /// Print the matched JSON instead of a short summary
        #[arg(long)]
        json: bool,
    },
    /// Probe endpoints: host[:port], https://, tls://, ssh://, ike:// (IKEv2 over UDP), quic:// (HTTP/3 over UDP), postgres://, mysql://, mssql://, oracle://, cockroach://, nats://, kafka://, amqps://, etcd://, vault://, smtp://, sips://, wss://, turns://, redis://, mongodb://, qdrant://, ...
    #[command(display_order = 3)]
    Probe {
        /// Endpoints, e.g. example.com, db.internal:5432, ssh://git.example.com, sips://pbx:5061, ike://vpn.example.com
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
    /// Send an HTTPS request that requires post-quantum key exchange
    #[command(
        display_order = 2,
        long_about = http::long_about(),
        after_help = http::help_after()
    )]
    Http {
        /// Send the request to this HTTPS URL (a URL without a scheme is treated as https://).
        #[arg(value_name = "URL", help_heading = "Request")]
        url: String,
        /// Use this request method: GET (default), HEAD, POST, PUT, DELETE or OPTIONS.
        #[arg(
            short = 'X',
            long = "request",
            value_name = "METHOD",
            help_heading = "Request"
        )]
        request: Option<String>,
        /// Send a HEAD request instead of GET or another method; this cannot be combined with -X/--request.
        #[arg(short = 'I', long = "head", help_heading = "Request")]
        head: bool,
        /// Send this request body as given, read bytes unchanged from a @FILE, or read stdin with @-.
        #[arg(
            short = 'd',
            long = "data",
            value_name = "DATA",
            help_heading = "Request"
        )]
        data: Option<String>,
        /// Add an extra request header in K: V form, repeatable, replacing a default header of the same name.
        #[arg(
            short = 'H',
            long = "header",
            value_name = "K: V",
            help_heading = "Request"
        )]
        headers: Vec<String>,
        /// Follow redirects (301, 302, 303, 307, 308) for at most 10 hops.
        #[arg(short = 'L', long = "location", help_heading = "Request")]
        location: bool,
        /// Offer only these comma-separated post-quantum groups in preference order; the default is X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024.
        #[arg(long = "groups", value_name = "LIST", help_heading = "TLS")]
        groups: Option<String>,
        /// Trust the PEM anchors in this file instead of the built-in web roots, for a private CA.
        #[arg(long = "cacert", value_name = "FILE", help_heading = "TLS")]
        cacert: Option<PathBuf>,
        /// Send this server name for SNI and certificate verification instead of the URL host.
        #[arg(long = "sni", value_name = "NAME", help_heading = "TLS")]
        sni: Option<String>,
        /// Wait up to this many seconds for the TCP connection (default 10).
        #[arg(
            long = "connect-timeout",
            value_name = "S",
            default_value_t = 10,
            help_heading = "TLS"
        )]
        connect_timeout: u64,
        /// Allow up to this many seconds for the whole request, including handshakes and redirects (default 60).
        #[arg(
            long = "max-time",
            value_name = "S",
            default_value_t = 60,
            help_heading = "TLS"
        )]
        max_time: u64,
        /// Exit 4 when the HTTP response status is 400 or above.
        #[arg(long = "fail", help_heading = "Output")]
        fail: bool,
    },
    /// Discover Services, Ingresses, Gateway API listeners and OpenShift Routes in a Kubernetes cluster and probe them (run as a pod).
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
        /// Don't probe Ingress TLS hosts, Gateway API listeners or OpenShift Route hosts.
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
        /// Read OpenShift Routes from `oc get routes -A -o json` output instead of the API.
        #[arg(long)]
        routes_json: Option<PathBuf>,
        /// Read Gateway API Gateways from `kubectl get gateways -A -o json` output instead of the API.
        #[arg(long)]
        gateways_json: Option<PathBuf>,
        /// Read Gateway API routes (HTTPRoute, GRPCRoute, TLSRoute; one file, or kubectl get ... -o json) instead of the API.
        #[arg(long, requires = "gateways_json")]
        gateway_routes_json: Option<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Audit the current kubectl context's cluster from here: runs `k8s` there as a short-lived Job,
    /// prints its report, removes what it created. Also `kubectl pq-doctor` (krew).
    #[command(display_order = 6)]
    Cluster {
        /// Only these namespaces (repeatable).
        #[arg(long = "namespace", short = 'n')]
        namespaces: Vec<String>,
        /// Skip these namespaces (repeatable).
        #[arg(long = "exclude-namespace")]
        exclude_namespaces: Vec<String>,
        /// Try TLS on every TCP port, not only ones that look like TLS, SSH or databases.
        #[arg(long)]
        all_ports: bool,
        /// Don't probe Ingress TLS hosts, Gateway API listeners or OpenShift Route hosts.
        #[arg(long)]
        no_ingresses: bool,
        /// Probes to run at once (in the cluster).
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=1024))]
        parallel: u16,
        #[command(flatten)]
        pace: Pace,
        /// The kubeconfig context to use. Default: the current context.
        #[arg(long, value_name = "NAME")]
        context: Option<String>,
        /// The kubeconfig file. Default: kubectl's ($KUBECONFIG, ~/.kube/config).
        #[arg(long, value_name = "FILE")]
        kubeconfig: Option<PathBuf>,
        /// The pq-doctor image the Job runs. Default: ghcr.io/fakiolinho/pq-doctor at this
        /// binary's version. Use an internal registry's copy where the cluster can't pull from ghcr.io.
        #[arg(long, value_name = "IMAGE")]
        image: Option<String>,
        /// The namespace for the run's ServiceAccount and Job (created and removed if it doesn't exist).
        #[arg(long, value_name = "NAMESPACE", default_value = cluster::DEFAULT_NAMESPACE)]
        job_namespace: String,
        /// Seconds to wait for the Job to finish.
        #[arg(long = "wait", value_name = "SECONDS", default_value_t = 300)]
        wait_secs: u64,
        /// Leave the run's objects in the cluster, for debugging.
        #[arg(long)]
        keep: bool,
        /// Remove what earlier runs left behind (an interrupted run), found by label, then exit.
        #[arg(long)]
        cleanup: bool,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Probe the published ports of Docker Swarm services (the ingress routing mesh) on a node's address.
    #[command(display_order = 7)]
    Swarm {
        /// Services to check (names or IDs). Default: every service.
        services: Vec<String>,
        /// Probe published ports on this address (a node, or a load balancer in front of the swarm).
        /// Default: the remote daemon's host (DOCKER_HOST), else the node's advertised address.
        #[arg(long, value_name = "ADDR")]
        swarm_host: Option<String>,
        /// Try TLS on every published TCP port, not only ones that look like TLS, SSH or databases.
        #[arg(long)]
        all_ports: bool,
        /// Probes to run at once.
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=1024))]
        parallel: u16,
        #[command(flatten)]
        pace: Pace,
        /// Read services from `docker service inspect $(docker service ls -q)` output instead of
        /// the docker CLI (needs --swarm-host).
        #[arg(long, requires = "swarm_host", conflicts_with = "services")]
        services_json: Option<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Probe the services in Nomad's service catalog (NOMAD_ADDR, NOMAD_TOKEN, NOMAD_CACERT).
    #[command(display_order = 8)]
    Nomad {
        /// Only this Nomad namespace. Default: NOMAD_NAMESPACE, else every namespace the token can read.
        #[arg(long, short = 'n', value_name = "NS")]
        namespace: Option<String>,
        /// Try TLS on every port, not only ones that look like TLS, SSH or databases.
        #[arg(long)]
        all_ports: bool,
        /// Probes to run at once.
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=1024))]
        parallel: u16,
        #[command(flatten)]
        pace: Pace,
        /// Read registrations from `nomad service info -json <name>` output instead of the API
        /// (repeatable).
        #[arg(long, conflicts_with = "namespace")]
        services_json: Vec<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Amazon ECS/Fargate: each load balancer listener's TLS policy (PQ or not), then probe it.
    #[command(display_order = 9)]
    Ecs {
        /// ECS clusters (names or ARNs). Default: every cluster in the region.
        #[arg(long = "cluster", value_name = "NAME", conflicts_with = "from_json")]
        clusters: Vec<String>,
        /// AWS region for the aws CLI. Default: AWS_REGION, AWS_DEFAULT_REGION, else the CLI's profile.
        #[arg(long, conflicts_with = "from_json")]
        region: Option<String>,
        /// Read saved aws CLI JSON instead of running it: `aws ecs describe-services`, `aws elbv2
        /// describe-target-groups`, `describe-load-balancers`, `describe-listeners` (repeatable).
        #[arg(long = "from-json", value_name = "FILE")]
        from_json: Vec<PathBuf>,
        /// Only judge the listeners' TLS policies; don't connect to the load balancers.
        #[arg(long)]
        no_probe: bool,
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
    /// Service meshes (Istio, Linkerd, Consul): the mesh's own mTLS between services, from its version and configuration.
    #[command(display_order = 10)]
    Mesh {
        /// Namespaces to look in (repeatable). Default: istio-system, linkerd, consul.
        #[arg(long = "namespace", short = 'n', value_name = "NS")]
        namespaces: Vec<String>,
        /// Read kubectl JSON instead of the API, e.g. `kubectl get deploy,ds,sts -n istio-system -o json`,
        /// `kubectl get meshes.consul.hashicorp.com -A -o json`, or `consul config read -kind mesh
        /// -name mesh` output (repeatable).
        #[arg(long = "from-json", value_name = "FILE", conflicts_with = "namespaces")]
        from_json: Vec<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// AWS, Google Cloud or Azure: every load balancer, CDN and app front end's TLS policy (PQ or not), and the managed certificates, through the cloud's own CLI.
    #[command(display_order = 11)]
    Cloud {
        /// Which cloud: aws, gcp or azure.
        #[arg(value_enum)]
        provider: cloud::Provider,
        /// aws: a region to scan (repeatable). Default: AWS_REGION, AWS_DEFAULT_REGION, else the CLI's profile.
        #[arg(long = "region", value_name = "REGION", conflicts_with = "from_json")]
        regions: Vec<String>,
        /// aws: every region enabled in the account (`aws ec2 describe-regions`).
        #[arg(long, conflicts_with_all = ["regions", "from_json"])]
        all_regions: bool,
        /// gcp: the project. Default: `gcloud config get-value project`.
        #[arg(long, conflicts_with = "from_json")]
        project: Option<String>,
        /// azure: the subscription (name or id). Default: the az CLI's current one.
        #[arg(long, conflicts_with = "from_json")]
        subscription: Option<String>,
        /// Read saved CLI JSON instead of running the CLI: files, or directories of *.json files
        /// (repeatable). The commands that make them are in the cloud guide.
        #[arg(long = "from-json", value_name = "FILE|DIR")]
        from_json: Vec<PathBuf>,
        /// Also connect to the public endpoints found (load balancers, CDN and app host names) for a
        /// TLS handshake each. Off by default: the policy verdicts need no connection.
        #[arg(long)]
        probe: bool,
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
    /// Audit running containers from the host (Docker, Podman, nerdctl/containerd, Incus): each one's TLS library, runtimes and services.
    #[command(display_order = 4)]
    Docker {
        /// Containers to audit (names or IDs). Default: every running container.
        containers: Vec<String>,
        /// The container engine's CLI to use. Default: the first of docker, podman, nerdctl on
        /// PATH. incus: LXC system containers (needs --binary; no --no-exec).
        #[arg(long, value_enum, value_name = "ENGINE")]
        engine: Option<docker::Engine>,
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
    #[command(display_order = 14)]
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
    #[command(display_order = 12)]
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
    #[command(display_order = 13)]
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
    #[command(display_order = 15)]
    Verify {
        /// The evidence pack: a .zip with MANIFEST.json and MANIFEST.json.sig
        pack: PathBuf,
        /// The signer you expect: its base64 Ed25519 public key or its fingerprint (32 hex digits, colons optional).
        /// Without it the key inside the pack is used, and the output says so.
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key)]
        key: Option<String>,
        /// Pin the ML-DSA-65 co-signer key or fingerprint (base64 public key or 32 hex digits)
        #[arg(long, value_name = "KEY", value_parser = verify::parse_pq_key)]
        pq_key: Option<String>,
        /// Pin the independent assessor's Ed25519 key or fingerprint (requires an ASSESSOR.json endorsement)
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key)]
        assessor_key: Option<String>,
        /// Pin the independent assessor's ML-DSA-65 key or fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_pq_key)]
        assessor_pq_key: Option<String>,
        /// A signed transparency/revocation statement (JSON) to check against the pack
        #[arg(long, value_name = "FILE")]
        transparency: Option<PathBuf>,
        /// Pin the transparency signer's Ed25519 key or fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key, requires = "transparency")]
        transparency_key: Option<String>,
        /// Pin the transparency signer's ML-DSA-65 key or fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_pq_key, requires = "transparency")]
        transparency_pq_key: Option<String>,
        /// Enforce a local verification policy (JSON, pq-doctor-policy/1)
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
        /// Re-probe the target endpoints recorded in the attestation and compare their verdicts
        #[arg(long, requires = "online")]
        live: bool,
    },
    /// Check a signed --json report offline: its Ed25519 signature, optional ML-DSA-65 co-signature and signer.
    #[command(display_order = 22)]
    VerifyReport {
        /// The saved --json report, signed with --sign-key (- reads stdin)
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// The signer you expect: its base64 Ed25519 public key or its fingerprint (32 hex digits, colons optional).
        /// Without it the key inside the report is used, and the output says so.
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key)]
        key: Option<String>,
        /// Pin the ML-DSA-65 co-signer key or fingerprint (base64 public key or 32 hex digits)
        #[arg(long, value_name = "KEY", value_parser = verify::parse_pq_key)]
        pq_key: Option<String>,
    },
    /// Send this host's scan (or a saved --json report) to a fleet server that accepts pq-doctor JSON. Contacts only that URL (--online adds the scan's outbound checks); the token comes from PQ_DOCTOR_TOKEN.
    #[command(display_order = 16)]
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
    /// Upload a signed attestation pack (.zip) to a fleet/evidence server that accepts pq-doctor attestations (multipart/form-data: pack and optional transparency). Contacts only the URL you give; the token comes from PQ_DOCTOR_TOKEN.
    #[command(display_order = 29)]
    PushAttestation {
        /// The server's attestation import URL, e.g. https://api.hammercontrol.com/v1/attestations. HTTPS only
        /// (http:// is accepted for a server on this machine, for testing).
        url: String,
        /// The signed attestation pack (.zip) to upload (- reads stdin)
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Optional detached transparency/revocation statement (JSON) to upload with the pack
        #[arg(long, value_name = "FILE")]
        transparency: Option<PathBuf>,
        /// Also trust the CA certificates in this PEM file (a private CA). The Mozilla roots are
        /// always trusted; certificate checks can't be turned off.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        #[command(flatten)]
        wait: Wait,
    },
    /// Merge saved --json reports (files, directories of *.json, or - for stdin, one report or NDJSON) into one fleet view: each asset's coverage, what to fix first across the fleet, every row. Reads only local files.
    #[command(display_order = 17)]
    Merge {
        /// Reports: files, directories (every *.json and *.ndjson under them) or - for stdin
        #[arg(required = true, value_name = "REPORTS|DIR|-")]
        sources: Vec<PathBuf>,
        /// Keep every report. Default: only the newest (by generated_at_unix) per asset and scope.
        #[arg(long)]
        all: bool,
        /// Group the table, HTML and Markdown by asset, os, scope or label:<KEY> (an --asset-label key).
        #[arg(long, value_name = "BY", default_value = "asset", value_parser = fleet::parse_group_by)]
        group_by: fleet::GroupBy,
        /// Print a CycloneDX 1.6 CBOM of every report's components instead of a table.
        #[arg(long)]
        cbom: bool,
        #[command(flatten)]
        judge: MergeJudge,
    },
    /// Compare two saved --json reports: new, regressed, improved, changed and removed rows. Reads only local files.
    #[command(display_order = 21)]
    Diff {
        /// The baseline report, saved with --json
        #[arg(value_name = "BEFORE")]
        before: PathBuf,
        /// The newer report to compare against the baseline
        #[arg(value_name = "AFTER")]
        after: PathBuf,
        /// Exit with status 2 if any new row isn't PQ ready or any row regressed (got worse than BEFORE).
        #[arg(long)]
        fail_on_new: bool,
    },
    /// Audit a repository's source code and deployment configs (PHP/Laravel, Node/JS/TS, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation, Dockerfiles/Compose/Kubernetes/Helm/nginx/Apache/HAProxy) for post-quantum gaps, including data-at-rest, key-custody and code-signing/notarization references. Read-only and offline.
    #[command(display_order = 23)]
    Code {
        /// Repository or directory to scan
        #[arg(default_value = ".", value_name = "PATH")]
        path: PathBuf,
        /// Print a unified diff of the safe fixes without changing files
        #[arg(long, conflicts_with = "write")]
        diff: bool,
        /// Apply the safe fixes to files in the repository (database sslmode and OpenSSL group lists)
        #[arg(long)]
        write: bool,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: MergeJudge,
        /// NIST profile adds the classical-tier status and change dates.
        #[arg(long, value_enum, value_name = "PROFILE", default_value = "pq")]
        profile: profile::Profile,
    },
    /// Audit a project end to end: source code (all supported stacks), this host (unless --no-host) and optional targets, in one report and fix plan.
    #[command(display_order = 24)]
    Audit {
        /// Repository or source directory to scan
        #[arg(default_value = ".", value_name = "PATH")]
        path: PathBuf,
        /// Also probe this endpoint (repeatable): host[:port], https://, ssh://, postgres://, ...
        #[arg(long = "target", value_name = "TARGET")]
        targets: Vec<String>,
        /// Skip the local host audit (source code and --target endpoints only)
        #[arg(long)]
        no_host: bool,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Build a signed vendor evidence bundle (.zip): audit the project, this host (unless --no-host) and targets, then package the signed JSON report, HTML, Markdown, CBOM and methodology. Requires -o FILE.zip and --sign-key.
    #[command(display_order = 25)]
    Bundle {
        /// Repository or source directory to audit
        #[arg(default_value = ".", value_name = "PATH")]
        path: PathBuf,
        /// Also probe this endpoint (repeatable): host[:port], https://, ssh://, postgres://, ...
        #[arg(long = "target", value_name = "TARGET")]
        targets: Vec<String>,
        /// Skip the local host audit (source code/configs and --target probes only)
        #[arg(long)]
        no_host: bool,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Build a signed post-quantum readiness attestation (.zip, format pq-doctor-attestation/4): audit the project, this host (unless --no-host) and targets, probe targets for signature readiness, scan the path for certificate/SSH public keys and keystore metadata, record source/config data-at-rest and key-custody inventory, and optionally include cloud/KMS data-at-rest rows from saved cloud CLI JSON as cloud-evidence.json. Adds attestation.json plus auth-evidence.json, data-evidence.json and cloud-evidence.json with explicit claims, subject binding, evidence hashes, validity and limitations. Requires -o FILE.zip, --sign-key and --sign-pq-key.
    #[command(display_order = 26)]
    Attest {
        /// Repository or source directory to audit
        #[arg(default_value = ".", value_name = "PATH")]
        path: PathBuf,
        /// Also probe this endpoint (repeatable): host[:port], https://, ssh://, postgres://, ...
        #[arg(long = "target", value_name = "TARGET")]
        targets: Vec<String>,
        /// Skip the local host audit (source code/configs and --target probes only)
        #[arg(long)]
        no_host: bool,
        /// How many days the attestation is valid (1 to 3650)
        #[arg(long, default_value_t = attestation::DEFAULT_VALID_DAYS, value_name = "DAYS", value_parser = clap::value_parser!(u16).range(1..=i64::from(attestation::MAX_VALID_DAYS)))]
        valid_days: u16,
        /// Optional verifier challenge nonce to bind this attestation to a request
        #[arg(long, value_name = "NONCE", value_parser = attestation::parse_nonce)]
        nonce: Option<String>,
        /// Include cloud/KMS data-at-rest rows from saved cloud CLI JSON (aws, gcp or azure); requires --cloud-json
        #[arg(long, value_enum, requires = "cloud_json")]
        cloud: Option<cloud::Provider>,
        /// Saved cloud CLI JSON files or directories to include in cloud-evidence.json (repeatable); requires --cloud
        #[arg(long = "cloud-json", value_name = "FILE|DIR", requires = "cloud")]
        cloud_json: Vec<PathBuf>,
        #[command(flatten)]
        judge: Judge,
        #[command(flatten)]
        wait: Wait,
    },
    /// Countersign a verified attestation pack with an independent assessor's keys (Ed25519 + ML-DSA-65), adding ASSESSOR.json without changing the operator's manifest. Requires -o FILE.zip, --sign-key and --sign-pq-key.
    #[command(display_order = 27)]
    Countersign {
        /// The attestation pack (.zip with attestation.json)
        pack: PathBuf,
        /// Pin the pack's signer: base64 Ed25519 public key or its fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key)]
        key: Option<String>,
        /// Pin the pack's ML-DSA-65 co-signer key or fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_pq_key)]
        pq_key: Option<String>,
        /// Assessor or organisation name recorded in ASSESSOR.json
        #[arg(long, value_name = "NAME", value_parser = assessor::parse_name)]
        assessor: Option<String>,
        /// Statement the assessor signs (default: reviewed the evidence and countersigned)
        #[arg(long, value_name = "TEXT", value_parser = assessor::parse_statement)]
        statement: Option<String>,
    },
    /// Issue a signed transparency or revocation statement for an attestation pack (Ed25519 + ML-DSA-65). Requires -o FILE.json, --sign-key and --sign-pq-key.
    #[command(display_order = 28)]
    Transparency {
        /// The attestation pack (.zip with attestation.json)
        pack: PathBuf,
        /// Pin the pack's signer: base64 Ed25519 public key or its fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_key)]
        key: Option<String>,
        /// Pin the pack's ML-DSA-65 co-signer key or fingerprint
        #[arg(long, value_name = "KEY", value_parser = verify::parse_pq_key)]
        pq_key: Option<String>,
        /// Statement status: logged (default) or revoked
        #[arg(long, default_value = "logged", value_parser = ["logged", "revoked"])]
        status: String,
        /// Transparency log name or URL recorded in the statement
        #[arg(long, value_name = "NAME", value_parser = transparency::parse_log)]
        log: Option<String>,
        /// Reason recorded in a revocation statement
        #[arg(long, value_name = "TEXT", value_parser = transparency::parse_reason)]
        reason: Option<String>,
    },
    /// Audit certificate and SSH public-key files for post-quantum signature readiness: parse PEM/DER certificates and SSH public keys, grade their key and signature algorithms, and optionally print a CycloneDX CBOM. Read-only and offline.
    #[command(display_order = 31)]
    Keys {
        /// Files or directories to scan (default: .)
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: MergeJudge,
        /// NIST profile adds the classical-tier status and change dates.
        #[arg(long, value_enum, value_name = "PROFILE", default_value = "pq")]
        profile: profile::Profile,
    },
    /// Grade blockchain public keys and signatures (Bitcoin/Ethereum secp256k1, Solana/Ed25519, DER ECDSA and explicit post-quantum scheme names) in JSON signing reports and text files, or run a local signing probe (--probe bitcoin|ethereum|solana). Offline and read-only; never reads private keys.
    #[command(display_order = 33)]
    Blockchain {
        /// Files or directories to scan (default: .)
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Run a local signing probe with the product's own CLI: bitcoin, ethereum or solana
        #[arg(long, value_parser = ["bitcoin", "ethereum", "solana"], conflicts_with = "paths")]
        probe: Option<String>,
        #[command(flatten)]
        rows: Rows,
        #[command(flatten)]
        judge: MergeJudge,
        /// NIST profile adds the classical-tier status and change dates.
        #[arg(long, value_enum, value_name = "PROFILE", default_value = "pq")]
        profile: profile::Profile,
    },
    /// Grade live TLS certificate/handshake signatures and SSH host-key algorithms for post-quantum readiness. Read-only handshakes; no application data; checks the presented certificate chain without trust-anchor validation.
    #[command(display_order = 32)]
    Signatures {
        /// Endpoints, e.g. example.com, db.internal:5432, ssh://git.example.com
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
        judge: MergeJudge,
        #[command(flatten)]
        wait: Wait,
        /// NIST profile adds the classical-tier status and change dates.
        #[arg(long, value_enum, value_name = "PROFILE", default_value = "pq")]
        profile: profile::Profile,
    },
    /// Print a shell completion script: bash, zsh, fish, powershell or elvish (see the install docs for where it goes).
    #[command(display_order = 19)]
    Completions {
        /// The shell to complete for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the man page (roff), e.g. `pq-doctor man > pq-doctor.1`.
    #[command(display_order = 20)]
    Man,
    /// Speak the Model Context Protocol (MCP) over stdin/stdout for AI agents: scan, probe, code, verify and verify-report tools.
    #[command(display_order = 30)]
    Mcp,
    /// Serve a self-hosted trace endpoint over HTTPS for the outbound checks on an internal network (--trace-url). The only command that listens.
    #[command(display_order = 18)]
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

/// `cluster`'s options from the command line.
fn cluster_options(cli: &Cli) -> cluster::Options {
    match &cli.command {
        Some(Cmd::Cluster {
            context,
            kubeconfig,
            image,
            job_namespace,
            wait_secs,
            keep,
            ..
        }) => cluster::Options {
            context: context.clone(),
            kubeconfig: kubeconfig.clone(),
            image: image.clone().unwrap_or_else(cluster::default_image),
            namespace: job_namespace.clone(),
            keep: *keep,
            wait: Duration::from_secs((*wait_secs).max(30)),
        },
        _ => unreachable!("cluster_options outside `cluster`"),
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
    findings: Vec<Finding>,
    footer: &str,
    os: &heal::Os,
    summary: Option<Summary>,
    coverage: Option<Coverage>,
) -> Result<ExitCode> {
    emit_with_opts(cli, scope, findings, footer, os, summary, coverage, true)
}

#[allow(clippy::too_many_arguments)]
fn emit_with_opts(
    cli: &Cli,
    scope: &str,
    mut findings: Vec<Finding>,
    footer: &str,
    os: &heal::Os,
    summary: Option<Summary>,
    coverage: Option<Coverage>,
    show_header: bool,
) -> Result<ExitCode> {
    profile::apply(&mut findings, cli.profile, os);
    heal::attach(&mut findings, os);
    if scope == "host" {
        report::assign_sections(&mut findings);
    }
    mark_declared(&mut findings, &cli.declared_targets);
    let mut unreachable = unreachable_targets(&cli.declared_targets, &findings);
    let redacted_footer;
    let (footer, summary) = match redact::active() {
        Some(r) => {
            r.findings(&mut findings);
            for u in &mut unreachable {
                u.name = r.text(&u.name);
                u.text = r.text(&u.text);
                u.detail = r.text(&u.detail);
            }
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
    report::assign_ids(&mut findings);
    let coverage = coverage.unwrap_or_else(|| Coverage::of(&findings));
    let gate = evaluate_gate(
        cli.strict,
        cli.strict_partial,
        cli.min_coverage,
        cli.allow_unreachable,
        &unreachable,
        &findings,
        &coverage,
    );
    let gate_status = if gate_requested(cli) {
        gate.exit_code
    } else {
        0
    };
    let code = ExitCode::from(gate_status);
    let otel_report = if otlp::configured(cli.otel_endpoint.as_deref()) {
        Some(cli.report(
            scope,
            findings.clone(),
            coverage,
            summary.as_ref().map(|s| s.json.clone()),
        ))
    } else {
        None
    };
    let github_report = if cli.github_summary.is_some() || cli.github_annotations {
        Some(cli.report(
            scope,
            findings.clone(),
            coverage,
            summary.as_ref().map(|s| s.json.clone()),
        ))
    } else {
        None
    };
    let is_table = cli.format() == Format::Table && !cli.cbom;
    let lines: Vec<String> = if gate_requested(cli) && !cli.cbom {
        gate_lines(&gate, &unreachable, &findings, &coverage, scope)
    } else {
        Vec::new()
    };
    let mut out = if cli.cbom {
        let bom = cbom::build(&findings, scope, now() as i64, &cbom::serial());
        format!("{}\n", serde_json::to_string_pretty(&bom)?)
    } else {
        match cli.format() {
            Format::Json | Format::Markdown | Format::Sarif | Format::Prometheus => {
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
            Format::Table => table(
                cli,
                scope,
                &findings,
                footer,
                os,
                summary.as_ref(),
                show_header,
            ),
        }
    };
    if is_table && !lines.is_empty() {
        // Exactly one blank line between the body and the gate lines.
        while out.ends_with("\n\n\n") {
            out.pop();
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
        for line in &lines {
            out.push_str(&format!("  {line}\n"));
        }
    }
    if let Some(rep) = &github_report {
        if cli.github_annotations {
            eprint!("{}", export::github_annotations(rep));
        }
        if let Some(path) = &cli.github_summary {
            append_step_summary(path, &export::github_summary(rep))?;
        }
    }
    cli.deliver(&out)?;
    if !is_table {
        for line in &lines {
            eprintln!("{line}");
        }
    }
    REPORT_DELIVERED.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(rep) = otel_report {
        otlp::export_report(
            cli.otel_endpoint.as_deref(),
            Duration::from_secs(cli.timeout.max(1)),
            &rep,
            &[],
        )?;
    }
    Ok(code)
}

/// A declared target that ended with no verdict.
#[derive(Debug, Clone)]
struct Unreachable {
    /// User-facing host:port or raw target text.
    name: String,
    /// Gate reason code: dns, refused, timeout, closed, reset, not_tls,
    /// tls_alert or other.
    reason: String,
    /// Short human reason for terminal gate lines.
    text: String,
    /// Original error detail for the gate object.
    detail: String,
}

fn declared_targets(raw: &[String]) -> Vec<DeclaredTarget> {
    raw.iter()
        .map(|t| match target::parse_target(t) {
            Ok(x) => DeclaredTarget {
                name: format!("{}:{}", x.host, x.port),
                layer: x.label(),
            },
            Err(_) => DeclaredTarget {
                name: t.clone(),
                layer: t.clone(),
            },
        })
        .collect()
}

/// Mark findings that came from `--target` or a positional probe host.
fn mark_declared(findings: &mut [Finding], declared: &[DeclaredTarget]) {
    for f in findings {
        if declared.iter().any(|d| d.layer == f.layer) {
            f.declared = true;
        }
    }
}

fn classify_detail(detail: &str) -> (String, String) {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("failed to lookup")
        || lower.contains("resolving")
        || lower.contains("nodename nor servname")
        || lower.contains("dns lookup")
    {
        return ("dns".into(), "DNS lookup failed".into());
    }
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("no connection could be made")
    {
        return ("refused".into(), "connection refused".into());
    }
    if lower.contains("not with tls") || lower.contains("not a tls service") {
        return ("not_tls".into(), "not a TLS service".into());
    }
    if let Some(i) = lower.find("no reply within ") {
        let rest = &lower[i + "no reply within ".len()..];
        if let Some(s) = rest.split_whitespace().next() {
            if s.chars().all(|c| c.is_ascii_digit()) {
                return ("timeout".into(), format!("timed out after {s} s"));
            }
        }
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("wouldblock") {
        return ("timeout".into(), "timed out".into());
    }
    if lower.contains("connection reset") || lower.contains(" reset ") {
        return (
            "reset".into(),
            "connection reset before any TLS reply".into(),
        );
    }
    if lower.contains("closed")
        || lower.contains("unexpected end of file")
        || lower.contains("closed before any tls reply")
    {
        return (
            "closed".into(),
            "connection closed before any TLS reply".into(),
        );
    }
    if lower.contains("server sent ")
        || lower.contains("handshake_failure")
        || lower.contains("illegal_parameter")
        || lower.contains("protocol_version")
        || lower.contains("tls alert")
    {
        return ("tls_alert".into(), short_text(detail));
    }
    ("other".into(), short_text(detail))
}

fn short_text(detail: &str) -> String {
    detail
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect::<String>()
        .trim_end_matches([':', '.', ' '])
        .to_string()
}

fn unreachable_targets(declared: &[DeclaredTarget], findings: &[Finding]) -> Vec<Unreachable> {
    declared
        .iter()
        .filter_map(|d| match findings.iter().find(|f| f.layer == d.layer) {
            Some(f) if f.status == Status::Unknown => {
                let (reason, text) = match (&f.failure_reason, &f.failure_text) {
                    (Some(r), Some(t)) => (r.clone(), t.clone()),
                    _ => classify_detail(&f.detail),
                };
                Some(Unreachable {
                    name: d.name.clone(),
                    reason,
                    text,
                    detail: f.detail.clone(),
                })
            }
            Some(_) => None,
            None => Some(Unreachable {
                name: d.name.clone(),
                reason: "other".into(),
                text: "no result".into(),
                detail: "no result".into(),
            }),
        })
        .collect()
}

fn reason_waived_by_allow(reason: &str) -> bool {
    matches!(reason, "dns" | "refused" | "timeout")
}

fn gate_requested(cli: &Cli) -> bool {
    cli.strict || cli.strict_partial || cli.min_coverage.is_some()
}

fn gate_flags(strict: bool, strict_partial: bool, min_coverage: Option<u8>) -> Vec<String> {
    let mut flags = Vec::new();
    if strict {
        flags.push("strict".into());
    }
    if strict_partial {
        flags.push("strict-partial".into());
    }
    if min_coverage.is_some() {
        flags.push("min-coverage".into());
    }
    flags
}

fn gate_nist_row_label(f: &Finding) -> String {
    if !f.id.is_empty() {
        return f.id.clone();
    }
    if let Some(at) = f.detail.find(" at ") {
        let rest = &f.detail[at + 4..];
        let path = rest.split(':').next().unwrap_or("").trim();
        if !path.is_empty() {
            return format!("{} ({path})", f.layer);
        }
    }
    f.layer.clone()
}

fn evaluate_gate(
    strict: bool,
    strict_partial: bool,
    min_coverage: Option<u8>,
    allow_unreachable: bool,
    unreachable: &[Unreachable],
    findings: &[Finding],
    coverage: &Coverage,
) -> crate::report::Gate {
    let strict_like = strict || strict_partial;
    let partly_ready_rows = findings
        .iter()
        .filter(|f| f.status == Status::Partial)
        .count() as u64;
    if !strict && !strict_partial && min_coverage.is_none() {
        return crate::report::Gate {
            flags: Vec::new(),
            result: "pass".into(),
            exit_code: 0,
            min_coverage,
            unreachable: Vec::new(),
            allowed_unreachable: allow_unreachable,
            partly_ready_rows,
            failed_rows: Vec::new(),
            nist_disallowed_rows: Vec::new(),
            reasons: Vec::new(),
        };
    }
    let not_ready: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::NotPq)
        .collect();
    let partial: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Partial)
        .collect();
    let nist_disallowed: Vec<&Finding> = if profile::current() == profile::Profile::Nist {
        findings
            .iter()
            .filter(|f| nist::finding_disallowed(f))
            .collect()
    } else {
        Vec::new()
    };
    let nist_disallowed_rows: Vec<String> = nist_disallowed
        .iter()
        .map(|f| gate_nist_row_label(f))
        .collect();
    let strict_fail = strict_like && (!not_ready.is_empty() || !nist_disallowed.is_empty());
    let strict_partial_fail = strict_partial && !partial.is_empty();
    let coverage_fail = min_coverage.is_some_and(|m| coverage.below(m));
    let fail = strict_fail || strict_partial_fail || coverage_fail;
    let pq_reason = (strict_like && !not_ready.is_empty())
        || (strict_partial && !partial.is_empty())
        || coverage_fail;
    let nist_reason = strict_like && !nist_disallowed.is_empty();
    let mut reasons: Vec<String> = Vec::new();
    if pq_reason {
        reasons.push("post_quantum".into());
    }
    if nist_reason {
        reasons.push("nist_disallowed".into());
    }
    let mut failed_rows: Vec<String> = Vec::new();
    if fail {
        if strict_partial && (strict_fail || strict_partial_fail) {
            failed_rows = findings
                .iter()
                .filter(|f| matches!(f.status, Status::NotPq | Status::Partial))
                .map(|f| f.layer.clone())
                .collect();
        } else if strict_fail {
            failed_rows = not_ready.iter().map(|f| f.layer.clone()).collect();
        } else if coverage_fail {
            failed_rows = findings
                .iter()
                .filter(|f| matches!(f.status, Status::NotPq | Status::Partial))
                .map(|f| f.layer.clone())
                .collect();
        }
    }
    let answered_blocked = allow_unreachable
        && unreachable
            .iter()
            .any(|u| !reason_waived_by_allow(&u.reason));
    let (result, exit_code) = if fail {
        ("fail", 2)
    } else if (!allow_unreachable && !unreachable.is_empty()) || answered_blocked {
        ("could_not_test", 3)
    } else if coverage.total == 0 {
        ("nothing_judged", 3)
    } else {
        ("pass", 0)
    };
    crate::report::Gate {
        flags: gate_flags(strict, strict_partial, min_coverage),
        result: result.into(),
        exit_code,
        min_coverage,
        unreachable: unreachable
            .iter()
            .map(|u| crate::report::GateUnreachable {
                target: u.name.clone(),
                reason: u.reason.clone(),
                detail: u.detail.clone(),
            })
            .collect(),
        allowed_unreachable: allow_unreachable,
        partly_ready_rows,
        failed_rows,
        nist_disallowed_rows,
        reasons,
    }
}
fn gate_for_cli(cli: &Cli, findings: &[Finding], coverage: &Coverage) -> crate::report::Gate {
    let unreachable = unreachable_targets(&cli.declared_targets, findings);
    evaluate_gate(
        cli.strict,
        cli.strict_partial,
        cli.min_coverage,
        cli.allow_unreachable,
        &unreachable,
        findings,
        coverage,
    )
}

fn could_not_test_message(unreachable: &[Unreachable], flags: &[String]) -> String {
    let n = unreachable.len();
    let list: Vec<String> = unreachable
        .iter()
        .map(|u| format!("{} ({})", u.name, u.text))
        .collect();
    let mut names: Vec<String> = flags
        .iter()
        .filter(|f| matches!(f.as_str(), "strict" | "strict-partial" | "min-coverage"))
        .map(|f| format!("--{f}"))
        .collect();
    if names.is_empty() {
        names.push("--strict".into());
    }
    let verb = if names.len() == 1 { "needs" } else { "need" };
    format!(
        "Could not test (exit 3): {n} declared target{} {} verdict: {}. {} {verb} a verdict for every declared target. Add --allow-unreachable to skip targets that cannot be reached.",
        if n == 1 { "" } else { "s" },
        if n == 1 { "has no" } else { "have no" },
        list.join(", "),
        names.join(" and "),
    )
}

fn list_failed_rows(rows: &[String]) -> String {
    let shown: Vec<&str> = rows.iter().take(5).map(String::as_str).collect();
    let mut out = shown.join(", ");
    if rows.len() > 5 {
        out.push_str(&format!(" and {} more", rows.len() - 5));
    }
    out
}

fn gate_lines(
    gate: &crate::report::Gate,
    unreachable: &[Unreachable],
    findings: &[Finding],
    coverage: &Coverage,
    scope: &str,
) -> Vec<String> {
    let mut lines = Vec::new();
    match gate.result.as_str() {
        "fail" => {
            let not_ready = findings
                .iter()
                .filter(|f| f.status == Status::NotPq)
                .count();
            let partial = findings
                .iter()
                .filter(|f| f.status == Status::Partial)
                .count();
            if gate.reasons.iter().any(|r| r == "nist_disallowed")
                && gate
                    .flags
                    .iter()
                    .any(|f| f == "strict" || f == "strict-partial")
            {
                lines.push(format!(
                    "NIST tier disallowed (exit 2): {} row{}: {}. --strict --profile nist fails on rows disallowed for new use on that date.",
                    gate.nist_disallowed_rows.len(),
                    if gate.nist_disallowed_rows.len() == 1 { "" } else { "s" },
                    list_failed_rows(&gate.nist_disallowed_rows)
                ));
            } else if gate.flags.iter().any(|f| f == "strict-partial")
                && (not_ready > 0 || partial > 0)
            {
                let mut counts = Vec::new();
                if not_ready > 0 {
                    counts.push(format!("{not_ready} not ready"));
                }
                if partial > 0 {
                    counts.push(format!("{partial} partly ready"));
                }
                lines.push(format!(
                    "Not PQ ready (exit 2): {}: {}. --strict-partial fails on both.",
                    counts.join(", "),
                    list_failed_rows(&gate.failed_rows)
                ));
            } else if gate.failed_rows.is_empty()
                && gate.min_coverage.is_some_and(|m| coverage.below(m))
            {
                let p = coverage.percent.unwrap_or(0);
                lines.push(format!(
                    "Coverage {p}% is below --min-coverage {} (exit 2): {} of {} judged rows PQ ready.",
                    gate.min_coverage.unwrap_or(0),
                    coverage.pq,
                    coverage.total
                ));
            } else if gate.flags.iter().any(|f| f == "strict")
                && (not_ready > 0 || !gate.failed_rows.is_empty())
            {
                lines.push(format!(
                    "Not PQ ready (exit 2): {} row{}: {}. --strict fails on rows that are not PQ ready.",
                    gate.failed_rows.len(),
                    if gate.failed_rows.len() == 1 { "" } else { "s" },
                    list_failed_rows(&gate.failed_rows)
                ));
            } else if let Some(m) = gate.min_coverage.filter(|m| coverage.below(*m)) {
                let p = coverage.percent.unwrap_or(0);
                lines.push(format!(
                    "Coverage {p}% is below --min-coverage {m} (exit 2): {} of {} judged rows PQ ready.",
                    coverage.pq, coverage.total
                ));
            }
        }
        "could_not_test" => {
            if gate.allowed_unreachable
                && unreachable
                    .iter()
                    .any(|u| !reason_waived_by_allow(&u.reason))
            {
                let blocked: Vec<&Unreachable> = unreachable
                    .iter()
                    .filter(|u| !reason_waived_by_allow(&u.reason))
                    .collect();
                let names: Vec<&str> = blocked.iter().map(|u| u.name.as_str()).collect();
                let reasons: Vec<&str> = blocked.iter().map(|u| u.reason.as_str()).collect();
                lines.push(format!(
                    "Could not test (exit 3): {} answered but gave no verdict ({}). --allow-unreachable does not cover hosts that answered.",
                    names.join(", "),
                    reasons.join(", ")
                ));
            } else {
                lines.push(could_not_test_message(unreachable, &gate.flags));
            }
        }
        "nothing_judged" => {
            if gate.allowed_unreachable && !unreachable.is_empty() {
                lines.push("Nothing to judge (exit 3): every declared target was unreachable and no other row has a verdict.".into());
            } else if scope == "code" {
                lines.push("Nothing to judge (exit 3): source-only rows have no PQ verdict. Run pq-doctor scan/probe on the deployed runtime for a verdict, or omit --strict for a source-only check.".into());
            } else {
                lines.push("Nothing to judge (exit 3): no row has a PQ verdict. This gate needs at least one judged row.".into());
            }
        }
        "pass" => {
            if gate.allowed_unreachable && !unreachable.is_empty() {
                let list: Vec<String> = unreachable
                    .iter()
                    .map(|u| format!("{} ({})", u.name, u.text))
                    .collect();
                lines.push(format!(
                    "Gate passed with {} unreachable target{} allowed: {}.",
                    unreachable.len(),
                    if unreachable.len() == 1 { "" } else { "s" },
                    list.join(", ")
                ));
            }
            if gate.partly_ready_rows > 0 {
                let rows: Vec<&str> = findings
                    .iter()
                    .filter(|f| f.status == Status::Partial)
                    .map(|f| f.layer.as_str())
                    .collect();
                lines.push(format!(
                    "Gate passed with {} partly ready row{}: {}.",
                    rows.len(),
                    if rows.len() == 1 { "" } else { "s" },
                    rows.join(", ")
                ));
            }
        }
        _ => {}
    }
    lines
}

/// The exit status for a command's findings.
fn exit_for(cli: &Cli, findings: &[Finding], coverage: &Coverage) -> ExitCode {
    if !gate_requested(cli) {
        return ExitCode::from(0);
    }
    ExitCode::from(gate_for_cli(cli, findings, coverage).exit_code)
}

/// The command under the table that leads to the fix plan. No `sudo` on any
/// OS: pq-doctor needs no root; running as root only adds reads.
fn fix_hint(scope: &str, _os: &heal::Os) -> &'static str {
    match scope {
        "host" => "pq-doctor heal",
        "code" => "pq-doctor code . --fix",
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
#[allow(clippy::too_many_arguments)]
fn table(
    cli: &Cli,
    scope: &str,
    findings: &[Finding],
    footer: &str,
    os: &heal::Os,
    summary: Option<&Summary>,
    show_header: bool,
) -> String {
    let mut out = String::new();
    let mut st = ui::Style::detect(cli.color(), cli.style);
    st.verbose = cli.verbose;
    if findings.is_empty() {
        out.push_str("Nothing to report: no known services, ports or runtimes found.\n");
    } else {
        let table = if show_header {
            ui::render(findings, scope, !cli.brief, &st)
        } else {
            ui::render_without_header(findings, scope, !cli.brief, &st)
        };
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
            out.push_str(&h);
        }
        let mut with_ids = findings.to_vec();
        report::assign_ids(&mut with_ids);
        let x = exposure::build(&with_ids);
        if !cli.brief {
            if let Some(x) = &x {
                out.push_str(&ui::exposure(x, now() as i64, &st));
            }
        }
        if cli.profile == profile::Profile::Cnsa2 {
            out.push('\n');
            out.push_str(&ui::note(&ui::cnsa2_signature_note(x.as_ref()), &st));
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
        } else if matches!(&cli.command, Some(Cmd::Attest { .. })) {
            "PQ readiness attestation zip"
        } else if matches!(&cli.command, Some(Cmd::Bundle { .. })) {
            "evidence bundle zip"
        } else {
            cli.format().name()
        },
        gate: net::gate(),
    };
    let p = match &cli.command {
        None | Some(Cmd::Scan(_)) => plan::scan(&ctx, "scan"),
        Some(Cmd::Heal { from: None, .. }) => plan::scan(&ctx, "heal"),
        Some(Cmd::Heal { from: Some(f), .. }) => plan::files_only(&ctx, "heal --from", &[f]),
        Some(Cmd::Http {
            url,
            groups,
            cacert,
            connect_timeout,
            max_time,
            ..
        }) => plan::http(
            &ctx,
            url,
            groups.as_deref(),
            cacert.as_deref(),
            *connect_timeout,
            *max_time,
        ),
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
                let text = read_text_limited(f, 64 << 20)?;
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
        Some(Cmd::Cluster {
            namespaces,
            exclude_namespaces,
            all_ports,
            no_ingresses,
            parallel,
            pace,
            ..
        }) => {
            let o = cluster_options(cli);
            let args = cluster::job_args(
                namespaces,
                exclude_namespaces,
                *all_ports,
                *no_ingresses,
                *parallel,
                pace.rate,
                cli.timeout.max(1),
                cli.profile,
            );
            // No kubectl here: a plan runs nothing.
            plan::cluster(&ctx, &o, None, &args)
        }
        Some(Cmd::K8s {
            namespaces,
            exclude_namespaces,
            all_ports,
            no_ingresses,
            services_json,
            ingresses_json,
            routes_json,
            gateways_json,
            gateway_routes_json,
            parallel,
            pace,
            ..
        }) => {
            let files: Vec<&std::path::Path> = services_json
                .iter()
                .chain(ingresses_json.iter())
                .chain(routes_json.iter())
                .chain(gateways_json.iter())
                .chain(gateway_routes_json.iter())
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
                let read = |p: &PathBuf| -> Result<serde_json::Value> { read_json(p) };
                if let Some(p) = services_json {
                    k8s::services(&read(p)?, &filter, &mut d);
                }
                if let (Some(p), false) = (ingresses_json, no_ingresses) {
                    k8s::ingresses(&read(p)?, &filter, &mut d);
                }
                if let (Some(p), false) = (routes_json, no_ingresses) {
                    k8s::routes(&read(p)?, &filter, &mut d);
                }
                if !no_ingresses {
                    if let Some(gw) = gateways_json {
                        let routes = gateway_routes_json
                            .as_ref()
                            .map(read)
                            .transpose()?
                            .unwrap_or_else(|| serde_json::json!({"items": []}));
                        k8s::gateways(&read(gw)?, &routes, &filter, &mut d);
                    }
                }
                plan::k8s(&ctx, &files, Some(&d.targets), *no_ingresses, *all_ports)
            };
            p.outbound.push(plan::etiquette(pace.rate, *parallel));
            p
        }
        Some(Cmd::Docker {
            containers,
            engine,
            no_exec: true,
            ..
        }) => plan::docker_no_exec(
            &ctx,
            docker::Engine::pick(*engine, &docker::on_path),
            containers,
        ),
        Some(Cmd::Docker {
            containers,
            engine,
            image,
            binary,
            ..
        }) => plan::docker(
            &ctx,
            docker::Engine::pick(*engine, &docker::on_path),
            containers,
            image,
            binary.as_deref(),
        ),
        Some(Cmd::Swarm {
            swarm_host,
            all_ports,
            services_json,
            parallel,
            pace,
            ..
        }) => {
            let mut p = match services_json {
                Some(f) => {
                    let mut d = swarm::Discovery::default();
                    let host = swarm_host.as_deref().unwrap_or("");
                    swarm::services(&read_json(f)?, host, *all_ports, &mut d);
                    plan::swarm(&ctx, Some(f), Some(&d.targets), Some(host), *all_ports)
                }
                None => plan::swarm(&ctx, None, None, swarm_host.as_deref(), *all_ports),
            };
            p.outbound.push(plan::etiquette(pace.rate, *parallel));
            p
        }
        Some(Cmd::Nomad {
            all_ports,
            services_json,
            parallel,
            pace,
            ..
        }) => {
            let mut p = if services_json.is_empty() {
                plan::nomad(&ctx, &[], None, Some(&nomad::addr_from_env()?), *all_ports)
            } else {
                let mut d = nomad::Discovery::default();
                for f in services_json {
                    nomad::registrations(&read_json(f)?, *all_ports, &mut d)?;
                }
                plan::nomad(
                    &ctx,
                    &paths(services_json),
                    Some(&d.targets),
                    None,
                    *all_ports,
                )
            };
            p.outbound.push(plan::etiquette(pace.rate, *parallel));
            p
        }
        Some(Cmd::Ecs {
            clusters,
            region,
            from_json,
            no_probe,
            parallel,
            pace,
            ..
        }) => {
            let targets = if from_json.is_empty() {
                None
            } else {
                let mut data = ecs::Data::default();
                for f in from_json {
                    data.ingest(&read_json(f)?)
                        .with_context(|| format!("{}", f.display()))?;
                }
                Some(ecs::analyse(&data).targets)
            };
            let region = region.clone().or_else(|| {
                std::env::var("AWS_REGION")
                    .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                    .ok()
            });
            let mut p = plan::ecs(
                &ctx,
                &paths(from_json),
                targets.as_deref(),
                region.as_deref(),
                clusters,
                *no_probe,
            );
            if !no_probe {
                p.outbound.push(plan::etiquette(pace.rate, *parallel));
            }
            p
        }
        Some(Cmd::Mesh {
            namespaces,
            from_json,
            ..
        }) => plan::mesh(&ctx, &paths(from_json), &mesh_namespaces(namespaces)),
        Some(Cmd::Cloud {
            provider,
            regions,
            all_regions,
            project,
            subscription,
            from_json,
            probe,
            parallel,
            pace,
            ..
        }) => {
            cloud_flags(*provider, regions, *all_regions, project, subscription)?;
            let targets = if from_json.is_empty() || !probe {
                None
            } else {
                Some(cloud_from_files(*provider, from_json)?.targets)
            };
            let mut p = plan::cloud(
                &ctx,
                *provider,
                &paths(from_json),
                targets.as_deref(),
                &plan::CloudScope {
                    regions,
                    all_regions: *all_regions,
                    project: project.as_deref(),
                    subscription: subscription.as_deref(),
                },
                *probe,
            );
            if *probe {
                p.outbound.push(plan::etiquette(pace.rate, *parallel));
            }
            p
        }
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
        Some(Cmd::Code { path, .. }) => {
            let mut p = plan::files_only(&ctx, "code", &[path]);
            if cli.online {
                p.outbound
                    .push(format!("{INDEX_URL} (Post-Quantum Index lookup)"));
            }
            p
        }
        Some(Cmd::Keys { paths, .. }) => {
            let default = [PathBuf::from(".")];
            let refs: Vec<&std::path::Path> = if paths.is_empty() {
                default.iter().map(PathBuf::as_path).collect()
            } else {
                paths.iter().map(PathBuf::as_path).collect()
            };
            plan::files_only(&ctx, "keys", &refs)
        }
        Some(Cmd::Blockchain { paths, probe, .. }) => {
            if let Some(probe) = probe {
                let mut p = plan::files_only(&ctx, "blockchain", &[]);
                p.runs.push(format!(
                    "local {probe} signing probe: uses the product CLI with a throwaway key in a temporary directory"
                ));
                p
            } else {
                let default = [PathBuf::from(".")];
                let refs: Vec<&std::path::Path> = if paths.is_empty() {
                    default.iter().map(PathBuf::as_path).collect()
                } else {
                    paths.iter().map(PathBuf::as_path).collect()
                };
                plan::files_only(&ctx, "blockchain", &refs)
            }
        }
        Some(Cmd::Signatures {
            targets,
            files,
            sni,
            parallel,
            pace,
            ..
        }) => {
            let mut all = targets.clone();
            for f in files {
                let text = read_text_limited(f, 64 << 20)?;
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
            let mut p = plan::signatures(&ctx, &files, &ok, &bad);
            p.outbound.push(plan::etiquette(pace.rate, *parallel));
            p
        }
        Some(Cmd::Audit {
            path,
            targets,
            no_host,
            ..
        }) => {
            let mut p = if *no_host {
                plan::files_only(&ctx, "audit", &[path])
            } else {
                let mut p = plan::scan(&ctx, "audit");
                p.reads.push(format!(
                    "{}: source files (all supported stacks)",
                    path.display()
                ));
                p
            };
            p.command = "audit".into();
            if *no_host {
                p.reads = vec![format!(
                    "{}: source files (all supported stacks)",
                    path.display()
                )];
            }
            if cli.online {
                p.outbound
                    .push(format!("{INDEX_URL} (Post-Quantum Index lookup)"));
            }
            for t in targets {
                p.outbound.push(format!("{t}: probe (audit --target)"));
            }
            p
        }
        Some(Cmd::Bundle {
            path,
            targets,
            no_host,
            ..
        })
        | Some(Cmd::Attest {
            path,
            targets,
            no_host,
            ..
        }) => {
            let (name, what, needs) = if matches!(&cli.command, Some(Cmd::Attest { .. })) {
                (
                    "attest",
                    "signed post-quantum readiness attestation zip",
                    "`attest` needs -o FILE.zip, --sign-key FILE and --sign-pq-key FILE to run",
                )
            } else {
                (
                    "bundle",
                    "signed vendor evidence bundle zip",
                    "`bundle` needs -o FILE.zip and --sign-key FILE to run",
                )
            };
            let mut p = if *no_host {
                plan::files_only(&ctx, name, &[path])
            } else {
                let mut p = plan::scan(&ctx, name);
                p.reads.push(format!(
                    "{}: source files (all supported stacks)",
                    path.display()
                ));
                p
            };
            p.command = name.into();
            if cli.online {
                p.outbound
                    .push(format!("{INDEX_URL} (Post-Quantum Index lookup)"));
            }
            if let Some(Cmd::Attest {
                cloud: Some(provider),
                cloud_json,
                ..
            }) = &cli.command
            {
                p.reads.push(format!(
                    "cloud {}: saved {} CLI JSON files ({})",
                    provider.word(),
                    provider.cli(),
                    cloud_json
                        .iter()
                        .map(|f| f.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if *no_host {
                p.reads = vec![format!(
                    "{}: source files (all supported stacks)",
                    path.display()
                )];
            }
            p.writes = vec![match ctx.output {
                Some(o) => format!(
                    "{} ({what}; created or replaced, mode 0600 on unix)",
                    o.display()
                ),
                None => format!("none: {needs}"),
            }];
            for t in targets {
                p.outbound.push(format!("{t}: probe ({name} --target)"));
            }
            p
        }
        Some(Cmd::Countersign { pack, .. }) => {
            let mut p = plan::files_only(&ctx, "countersign", &[pack]);
            p.writes = vec![match ctx.output {
                Some(o) => format!(
                    "{} (countersigned evidence pack zip; created or replaced, mode 0600 on unix)",
                    o.display()
                ),
                None => "none: `countersign` needs -o FILE.zip, --sign-key FILE and --sign-pq-key FILE to run".to_string(),
            }];
            p
        }
        Some(Cmd::Transparency { pack, .. }) => {
            let mut p = plan::files_only(&ctx, "transparency", &[pack]);
            p.writes = vec![match ctx.output {
                Some(o) => format!(
                    "{} (signed transparency statement JSON; created or replaced, mode 0600 on unix)",
                    o.display()
                ),
                None => "none: `transparency` needs -o FILE.json, --sign-key FILE and --sign-pq-key FILE to run".to_string(),
            }];
            p
        }
        Some(Cmd::Verify {
            pack, policy, live, ..
        }) => {
            let mut p = plan::verify(&ctx, pack);
            if let Some(path) = policy {
                p.reads
                    .push(format!("{} (verification policy JSON)", path.display()));
            }
            if *live {
                p.outbound.push(
                    "targets recorded in the attestation's subject.targets: probe for live re-verification (verify --live; requires --online)"
                        .into(),
                );
            }
            p
        }
        Some(Cmd::VerifyReport { file, .. }) => {
            plan::files_only(&ctx, "verify-report", &[file.as_path()])
        }
        Some(Cmd::Push { url, file, ca, .. }) => plan::push(
            &ctx,
            file.as_deref(),
            &push::Url::parse(url)?,
            ca.as_deref(),
            std::env::var_os(push::TOKEN_ENV).is_some_and(|t| !t.is_empty()),
        ),
        Some(Cmd::PushAttestation {
            url,
            file,
            transparency,
            ca,
            ..
        }) => plan::push_attestation(
            &ctx,
            file,
            transparency.as_deref(),
            &push::Url::parse(url)?,
            ca.as_deref(),
            std::env::var_os(push::TOKEN_ENV).is_some_and(|t| !t.is_empty()),
        ),
        Some(Cmd::Merge { sources, .. }) => plan::merge(&ctx, sources),
        Some(Cmd::Diff { before, after, .. }) => {
            plan::files_only(&ctx, "diff", &[before.as_path(), after.as_path()])
        }
        Some(Cmd::Index { source, .. }) => {
            let mut p = plan::files_only(&ctx, "index", &[]);
            if source.starts_with("http://") || source.starts_with("https://") {
                p.outbound
                    .push(format!("{source} (Post-Quantum Index API)"));
            } else {
                p.reads.push(format!("{source} (Post-Quantum Index JSON)"));
            }
            p
        }
        Some(Cmd::Completions { .. }) => plan::files_only(&ctx, "completions", &[]),
        Some(Cmd::Man) => plan::files_only(&ctx, "man", &[]),
        Some(Cmd::Mcp) => plan::files_only(&ctx, "mcp", &[]),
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
    if let Some(line) = otlp::plan_line(cli.otel_endpoint.as_deref(), ctx.gate.airgap.is_some())? {
        p.outbound.push(line);
    }
    if let Some(k) = &cli.sign_key {
        p.reads.push(k.display().to_string());
    }
    if let Some(k) = &cli.sign_pq_key {
        p.reads.push(k.display().to_string());
    }
    if !cli.cbom
        && cli.format() != Format::Table
        && !matches!(
            cli.command,
            Some(Cmd::Push { .. } | Cmd::Diff { .. } | Cmd::VerifyReport { .. })
        )
    {
        plan::add_identity(&mut p);
    }
    if cli.profile == profile::Profile::Cnsa2 {
        let extra = "--profile cnsa2: up to two more TLS handshakes per TLS target, to the same host and port: one offering only pure MLKEM1024 (if refused, one more offering the hybrid SecP384r1MLKEM1024, to say how close it is), and, if accepted, one offering MLKEM1024 first among other groups";
        if !p.outbound.is_empty() {
            p.outbound.push(extra.into());
        } else if !p.local_connections.is_empty() {
            p.local_connections.push(extra.into());
        }
    }
    if cli.enumerate_groups {
        let extra = "--enumerate-groups: one independent TLS 1.3 handshake per named group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024) plus a separate TLS 1.2 handshake, without gating";
        if !p.outbound.is_empty() {
            p.outbound.push(extra.into());
        } else if !p.local_connections.is_empty() {
            p.local_connections.push(extra.into());
        }
    }
    // The plan itself always goes to stdout: --plan writes nothing.
    if cli.format() == Format::Json {
        println!("{}", serde_json::to_string_pretty(&p)?);
    } else {
        print!("{}", plan::render(&p));
    }
    Ok(ExitCode::SUCCESS)
}

/// A JSON file given on the command line.
fn read_json(p: &std::path::Path) -> Result<serde_json::Value> {
    let raw = read_limited(p, 64 << 20)?;
    crate::jsoncheck::parse(&raw).with_context(|| format!("{} is not JSON", p.display()))
}

fn read_text_limited(p: &std::path::Path, max: u64) -> Result<String> {
    let raw = read_limited(p, max)?;
    String::from_utf8(raw).with_context(|| format!("{} is not UTF-8 text", p.display()))
}

/// Read a small file up to `max` bytes.
fn read_limited(p: &std::path::Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let f = std::fs::File::open(p).with_context(|| format!("reading {}", p.display()))?;
    let mut buf = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", p.display()))?;
    if buf.len() as u64 > max {
        anyhow::bail!("{} is over the {max}-byte limit", p.display());
    }
    Ok(buf)
}

/// `mesh --namespace`, else the mesh namespaces.
fn mesh_namespaces(given: &[String]) -> Vec<String> {
    if given.is_empty() {
        mesh::NAMESPACES.iter().map(|s| s.to_string()).collect()
    } else {
        given.to_vec()
    }
}

/// `cloud`'s per-cloud flags: each only with its own cloud.
fn cloud_flags(
    p: cloud::Provider,
    regions: &[String],
    all_regions: bool,
    project: &Option<String>,
    subscription: &Option<String>,
) -> Result<()> {
    use cloud::Provider::*;
    let wrong = match p {
        Aws => project
            .as_ref()
            .map(|_| "--project")
            .or(subscription.as_ref().map(|_| "--subscription")),
        Gcp | Azure if !regions.is_empty() => Some("--region"),
        Gcp | Azure if all_regions => Some("--all-regions"),
        Gcp => subscription.as_ref().map(|_| "--subscription"),
        Azure => project.as_ref().map(|_| "--project"),
    };
    if let Some(flag) = wrong {
        anyhow::bail!(
            "{flag} is for `cloud {}`, not `cloud {}`",
            match flag {
                "--project" => "gcp",
                "--subscription" => "azure",
                _ => "aws",
            },
            p.word()
        );
    }
    Ok(())
}

/// `cloud --from-json`: the saved CLI output, judged.
fn cloud_from_files(p: cloud::Provider, files: &[PathBuf]) -> Result<cloud::Analysis> {
    cloud_from_files_at(p, files, now() as i64)
}

fn cloud_from_files_at(p: cloud::Provider, files: &[PathBuf], now: i64) -> Result<cloud::Analysis> {
    let inputs = cloud::read_inputs(files)?;
    Ok(match p {
        cloud::Provider::Aws => {
            let mut d = cloud::aws::Data::default();
            for (f, v) in &inputs {
                d.ingest(v, None).with_context(|| cloud::named(f))?;
            }
            cloud::aws::analyse(&d, now)
        }
        cloud::Provider::Gcp => {
            let mut d = cloud::gcp::Data::default();
            for (f, v) in &inputs {
                d.ingest(v).with_context(|| cloud::named(f))?;
            }
            cloud::gcp::analyse(&d, now)
        }
        cloud::Provider::Azure => {
            let mut d = cloud::azure::Data::default();
            for (f, v) in &inputs {
                d.ingest(v).with_context(|| cloud::named(f))?;
            }
            cloud::azure::analyse(&d, now)
        }
    })
}

/// `cloud` without --from-json: run the cloud's CLI.
fn cloud_fetch(
    p: cloud::Provider,
    regions: &[String],
    all_regions: bool,
    project: Option<&str>,
    subscription: Option<&str>,
) -> Result<cloud::Analysis> {
    cloud::preflight(
        net::gate(),
        p.cli(),
        p.apis(),
        &format!("pq-doctor cloud {}", p.word()),
    )?;
    let now = now() as i64;
    Ok(match p {
        cloud::Provider::Aws => {
            let home = ecs::region(regions.first().map(String::as_str))?;
            let regions = if all_regions {
                cloud::aws::all_regions(&home)?
            } else if regions.is_empty() {
                vec![home.clone()]
            } else {
                regions.to_vec()
            };
            cloud::aws::analyse(&cloud::aws::fetch(&home, &regions)?, now)
        }
        cloud::Provider::Gcp => {
            let project = cloud::gcp::project(project)?;
            cloud::gcp::analyse(&cloud::gcp::fetch(&project)?, now)
        }
        cloud::Provider::Azure => cloud::azure::analyse(&cloud::azure::fetch(subscription)?, now),
    })
}

/// "Skipped N ports that look plaintext or unknown (e.g. ...)".
fn skipped_note(skipped: &[String], what: &str, hint: &str) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    format!(
        "\nSkipped {} {what}{} that look{} plaintext or unknown (e.g. {}){hint}.",
        skipped.len(),
        if skipped.len() == 1 { "" } else { "s" },
        if skipped.len() == 1 { "s" } else { "" },
        skipped
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Probe discovered targets as named targets of `why`, at `rate`.
fn probe_discovered(
    cli: &Cli,
    targets: &[target::Target],
    why: &'static str,
    rate: Option<f64>,
    parallel: u16,
    timeout: Duration,
) -> Result<Vec<Finding>> {
    let why = net::Why::Target(why);
    net::refuse_targets(targets.iter().map(|t| (t.host.as_str(), t.port)), why)?;
    net::set_purpose(why);
    if let Some(r) = rate {
        net::set_rate(r);
    }
    let spin = progress::start("Probing", spin_color(cli.color));
    let findings = target::probe_all(targets, timeout, usize::from(parallel));
    drop(spin);
    Ok(findings)
}

fn paths(v: &[PathBuf]) -> Vec<&std::path::Path> {
    v.iter().map(PathBuf::as_path).collect()
}

/// Set once a command that may contact anything starts: the run then ends
/// with the contact line, error or not.
static CONTACT_LINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static CONTACT_STDOUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static REPORT_DELIVERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("__nist_tier") {
        return match nist::cli_main() {
            Ok(code) => code,
            Err(error) => {
                eprintln!("pq-doctor: {error:#}");
                ExitCode::from(1)
            }
        };
    }
    let code = match real_main() {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("{e:#}");
            let msg = match redact::active() {
                Some(r) => r.text(&msg),
                None => msg,
            };
            eprintln!("pq-doctor: {msg}");
            ExitCode::from(1)
        }
    };
    if CONTACT_LINE.load(std::sync::atomic::Ordering::Relaxed) {
        let line = net::gate().contact_line();
        let line = match redact::active() {
            Some(r) => r.text(&line),
            None => line,
        };
        if CONTACT_STDOUT.load(std::sync::atomic::Ordering::Relaxed)
            && REPORT_DELIVERED.load(std::sync::atomic::Ordering::Relaxed)
        {
            println!("{line}");
        } else {
            eprintln!("{line}");
        }
    }
    code
}

/// Explanation and prerequisites for `code --diff` / `--write`, on stderr so
/// stdout remains a patch that can be piped to `git apply`.
fn print_fix_notes(cli: &Cli, fixes: &[code::SafeFix]) {
    let st = ui::Style::detect_stderr(cli.color(), cli.style);
    let text = code::render_fix_notes(fixes, &st);
    if !text.is_empty() {
        eprint!("{text}");
    }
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

const SIGNATURES_FOOTER: &str = "The presented TLS certificate chain is checked (links, signatures, validity, hostname) but not against a trust anchor or revocation list; client certificates, code-signing keys, HSM/keystore keys and data at rest are not graded; key exchange is graded separately by `pq-doctor probe`.";
const INDEX_URL: &str = "https://postquantumindex.org/data/v1/index.json";

/// Load the Post-Quantum Index for `code`/`audit` deployment-image annotation.
/// Only runs with `--online`; an index outage degrades to the offline heuristics.
fn fetch_code_index(cli: &Cli, timeout: Duration) -> Option<crate::code_deploy::Index> {
    if !cli.online {
        return None;
    }
    match push::get_json(INDEX_URL, timeout) {
        Ok(body) => match String::from_utf8(body) {
            Ok(text) => match crate::code_deploy::Index::from_json(&text) {
                Ok(index) => Some(index),
                Err(err) => {
                    eprintln!("pq-doctor: could not read the Post-Quantum Index: {err}");
                    None
                }
            },
            Err(_) => {
                eprintln!("pq-doctor: Post-Quantum Index response is not UTF-8");
                None
            }
        },
        Err(err) => {
            eprintln!("pq-doctor: could not fetch the Post-Quantum Index: {err}");
            None
        }
    }
}

const FOOTER: &str = "Post-quantum = key exchange (protects recorded traffic). \
Certificates and SSH host keys are reported on a separate classical-tier axis with --profile nist.";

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
    let matches = match cmd.try_get_matches_from(cluster::plugin_args(args)) {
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
    nist::configure(cli.as_of.as_deref(), cli.nist_catalog.as_deref())?;
    CONTACT_STDOUT.store(
        cli.format() == Format::Table && !cli.cbom && cli.output.is_none(),
        std::sync::atomic::Ordering::Relaxed,
    );
    profile::set(cli.profile);
    tls::set_enumerate_groups(cli.enumerate_groups);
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
        Some(
            Cmd::Completions { .. }
                | Cmd::Man
                | Cmd::TraceServer { .. }
                | Cmd::Verify { .. }
                | Cmd::VerifyReport { .. }
                | Cmd::Mcp
                | Cmd::Http { .. }
        )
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

struct AuditOutcome {
    findings: Vec<Finding>,
    footer: String,
    root_asset: Option<String>,
    data: Option<crate::code_data::Inventory>,
    /// Code scan counts, exposed as the report's `summary` when present.
    counts: Option<serde_json::Value>,
}

/// `bundle` and `attest`: collect the audit, sign the report, and write the
/// signed zip (with attestation.json when `spec` is set).
fn bundle_like(
    cli: &Cli,
    path: &std::path::Path,
    targets: &[String],
    no_host: bool,
    timeout: Duration,
    spec: Option<bundle::AttestationSpec<'_>>,
    cloud_inputs: Option<(cloud::Provider, &[PathBuf])>,
) -> Result<ExitCode> {
    let purpose = if spec.is_some() {
        "attest target"
    } else {
        "bundle target"
    };
    let AuditOutcome {
        mut findings,
        footer,
        root_asset,
        data: data_inventory,
        ..
    } = collect_audit(cli, path, targets, no_host, timeout, purpose)?;
    let mut auth_findings = if spec.is_some() {
        Some(collect_auth_evidence(cli, path, targets, timeout)?)
    } else {
        None
    };
    let mut data_evidence =
        data_inventory.map(|inv| attestation::DataEvidence::from_inventory(&inv));
    if no_host && cli.asset.is_none() {
        if let Some(name) = root_asset {
            cli.default_asset(Some(name));
        }
    }
    let os = heal::Os::detect();
    profile::apply(&mut findings, cli.profile, &os);
    heal::attach(&mut findings, &os);
    let redacted_footer;
    let mut redacted_targets: Option<Vec<String>> = None;
    let footer = match redact::active() {
        Some(r) => {
            for t in targets {
                if let Ok(parsed) = target::parse_target(t) {
                    r.learn_host(&parsed.host);
                }
            }
            r.findings(&mut findings);
            if let Some((live, keys_findings, _)) = auth_findings.as_mut() {
                r.findings(live);
                r.findings(keys_findings);
            }
            if let Some(ev) = data_evidence.as_mut() {
                ev.redact(r);
            }
            redacted_targets = Some(targets.iter().map(|t| r.text(t)).collect());
            redacted_footer = r.text(&footer);
            redacted_footer.as_str()
        }
        None => footer.as_str(),
    };
    let auth_evidence = auth_findings.map(|(live, keys_findings, files)| {
        attestation::AuthEvidence::from_findings(&live, &keys_findings, files)
    });
    let coverage = Coverage::of(&findings);
    let report = cli.report("audit", findings.clone(), coverage, None);
    let created_at = report.generated_at_unix;
    let cloud_evidence = if let Some((provider, files)) = cloud_inputs {
        let analysis = cloud_from_files_at(provider, files, created_at as i64)?;
        if let Some(r) = redact::active() {
            r.learn_cloud_names(analysis.account.as_deref(), &analysis.names);
        }
        let mut ev = attestation::CloudEvidence::from_analysis(provider.word(), &analysis.rows);
        if let Some(r) = redact::active() {
            ev.redact(r);
        }
        Some(ev)
    } else {
        None
    };
    let mut report_value = serde_json::to_value(&report)?;
    cli.sign_value(&mut report_value)?;
    let meta = html::Meta {
        command: match redact::active() {
            Some(_) => "pq-doctor … --redact (command line withheld)".to_string(),
            None => html::command_line(),
        },
        host: None,
        footer: footer.to_string(),
        heal: false,
        fleet: None,
    };
    let html = html::render(&report_value, &meta);
    let markdown = export::markdown(&report);
    let mut cbom = cbom::build(&findings, "audit", created_at as i64, &cbom::serial());
    bundle::add_labels(&mut cbom, &report.identity.labels);
    let output = cli.output.as_deref().expect("validated in resolve");
    let built = bundle::build(&bundle::Inputs {
        report: &report,
        report_json: &report_value,
        html: &html,
        markdown: &markdown,
        cbom: &cbom,
        footer,
        created_at_unix: created_at,
        sign_key: cli.sign_key.as_deref().expect("validated in resolve"),
        pq_key: cli.sign_pq_key.as_deref(),
        attestation: spec,
        attestation_auth: auth_evidence.as_ref(),
        attestation_data: data_evidence.as_ref(),
        attestation_cloud: cloud_evidence.as_ref(),
        targets: redacted_targets.as_deref().unwrap_or(targets),
    })?;
    write_private(output, &built.bytes).with_context(|| format!("writing {}", output.display()))?;
    let kind = if spec.is_some() {
        "post-quantum readiness attestation"
    } else {
        "vendor evidence bundle"
    };
    eprintln!(
        "Wrote {} ({} bytes, {kind} signed by {}{})",
        output.display(),
        built.bytes.len(),
        built.fingerprint,
        if built.pq { " + ML-DSA-65" } else { "" }
    );
    Ok(exit_for(cli, &findings, &coverage))
}

/// Gather the evidence behind attestation v2's authentication-signatures
/// claim: live signature probes of the same `--target` endpoints (no
/// application data; presented-chain checks, no trust-anchor validation) and the certificate/SSH
/// public-key inventory under the audited path.
fn collect_auth_evidence(
    cli: &Cli,
    path: &std::path::Path,
    targets: &[String],
    timeout: Duration,
) -> Result<(Vec<Finding>, Vec<Finding>, u64)> {
    let mut parsed = Vec::new();
    let mut live = Vec::new();
    for raw in targets {
        match target::parse_target(raw) {
            Ok(t) => parsed.push(t),
            Err(e) => live.push(
                Finding::new(raw.clone(), Status::Unknown, format!("{e:#}"))
                    .with_check("tls-signature"),
            ),
        }
    }
    if !parsed.is_empty() {
        // collect_audit already set the target purpose and checked the gate.
        let spin = progress::start("Probing signatures", spin_color(cli.color));
        live.extend(signatures::probe_all(&parsed, timeout, 8));
        drop(spin);
    }
    let scan = keys::scan(&[path.to_path_buf()])?;
    Ok((live, scan.findings, scan.files as u64))
}

/// Collect the rows and notes for `audit` and `bundle`: host audit unless
/// `no_host`, source/deployment config scan, and explicit target probes.
/// Returns the rows, the footer notes and the scanned repository name.
fn collect_audit(
    cli: &Cli,
    path: &std::path::Path,
    targets: &[String],
    no_host: bool,
    timeout: Duration,
    purpose: &'static str,
) -> Result<AuditOutcome> {
    let mut findings = Vec::new();
    let mut footers: Vec<String> = Vec::new();
    let mut data_inventory = None;
    if !no_host {
        let (mut host_findings, host_footer) = scan_host(cli, timeout)?;
        report::assign_sections(&mut host_findings);
        findings.extend(host_findings);
        footers.push(host_footer);
    }
    let code_index = fetch_code_index(cli, timeout);
    let code_scan = code::scan_with_index(path, code_index.as_ref())?;
    let scanned_code = code_scan.source_files > 0 || !code_scan.findings.is_empty();
    let root_asset = scanned_code
        .then(|| {
            code_scan
                .root
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })
        .flatten();
    let counts = Some(code_scan.counts.clone());
    if scanned_code {
        findings.extend(code_scan.findings.clone());
        footers.push(code_scan.footer.clone());
        data_inventory = Some(code_scan.data);
    }
    if !targets.is_empty() {
        let mut parsed = Vec::new();
        for t in targets {
            match target::parse_target(t) {
                Ok(x) => parsed.push(x),
                Err(e) => {
                    let mut f = Finding::new(t.clone(), Status::Unknown, format!("{e:#}"));
                    f.declared = true;
                    findings.push(f);
                }
            }
        }
        let why = net::Why::Target(purpose);
        net::refuse_targets(parsed.iter().map(|t| (t.host.as_str(), t.port)), why)?;
        net::set_purpose(why);
        let spin = progress::start("Probing", spin_color(cli.color));
        let start = findings.len();
        findings.extend(target::probe_all(&parsed, timeout, 16));
        for f in &mut findings[start..] {
            f.declared = true;
        }
        drop(spin);
    }
    Ok(AuditOutcome {
        findings,
        footer: footers.join("\n"),
        root_asset,
        data: data_inventory,
        counts,
    })
}

/// `merge`: read the reports, build the fleet, print it. Reads only the
/// files it is given.
fn merge(cli: &Cli, sources: &[PathBuf], all: bool, by: &fleet::GroupBy) -> Result<ExitCode> {
    let loaded = fleet::load(sources)?;
    let r = redact::active();
    for w in &loaded.skipped {
        let w = match r {
            Some(r) => r.text(w),
            None => w.clone(),
        };
        eprintln!("pq-doctor: skipped {w}");
    }
    if loaded.reports.is_empty() {
        anyhow::bail!(
            "no pq-doctor reports to merge ({} skipped); save them with `pq-doctor <command> --json`",
            loaded.skipped.len()
        );
    }
    let skipped = loaded.skipped.len();
    let f = fleet::build(loaded.reports, all, by, r);
    let coverage = Coverage::of(&f.findings);
    let code = exit_for(cli, &f.findings, &coverage);
    let otel_report = if otlp::configured(cli.otel_endpoint.as_deref()) {
        if cli.wants_default_asset() {
            cli.default_asset(Some("fleet".into()));
        }
        let ids: Vec<String> = f.findings.iter().map(|x| x.id.clone()).collect();
        let mut rep = cli.report(
            "fleet",
            f.findings.clone(),
            coverage,
            Some(f.summary(by, skipped)),
        );
        for (x, id) in rep.findings.iter_mut().zip(ids) {
            x.id = id;
        }
        rep.exposure = exposure::build(&rep.findings);
        rep.profile = f.profile();
        Some(rep)
    } else {
        None
    };
    let out = if cli.cbom {
        format!("{}\n", serde_json::to_string_pretty(&f.cbom(now() as i64))?)
    } else {
        match cli.format() {
            Format::Table => {
                let mut st = ui::Style::detect(cli.color(), cli.style);
                st.verbose = cli.verbose;
                fleet::table(&f, by, skipped, &st)
            }
            Format::Markdown => fleet::markdown(&f, by),
            fmt => {
                if cli.wants_default_asset() {
                    cli.default_asset(Some("fleet".into()));
                }
                let ids: Vec<String> = f.findings.iter().map(|x| x.id.clone()).collect();
                let mut report = cli.report(
                    "fleet",
                    f.findings.clone(),
                    coverage,
                    Some(f.summary(by, skipped)),
                );
                // Report::new numbers rows per report; a fleet keeps `<asset>/<id>`.
                for (x, id) in report.findings.iter_mut().zip(ids) {
                    x.id = id;
                }
                report.exposure = exposure::build(&report.findings);
                report.profile = f.profile();
                #[derive(serde::Serialize)]
                struct FleetReport<'a> {
                    #[serde(flatten)]
                    report: &'a Report,
                    assets: &'a [fleet::Asset],
                }
                let doc = FleetReport {
                    report: &report,
                    assets: &f.assets,
                };
                match fmt {
                    Format::Prometheus => prometheus::report_with_assets(&report, &f.assets),
                    Format::Sarif => format!(
                        "{}\n",
                        serde_json::to_string_pretty(&export::sarif(&report))?
                    ),
                    Format::Html => {
                        let meta = html::Meta {
                            command: match r {
                                Some(_) => {
                                    "pq-doctor … --redact (command line withheld)".to_string()
                                }
                                None => html::command_line(),
                            },
                            host: None,
                            footer: "Each asset's rows are as its own report found them; pq-doctor merge contacted nothing.".into(),
                            heal: false,
                            fleet: Some(html::FleetMeta {
                                group_by: by.name(),
                                groups: f.groups.clone(),
                            }),
                        };
                        html::render(&serde_json::to_value(&doc)?, &meta)
                    }
                    _ => cli.json(&doc)?,
                }
            }
        }
    };
    cli.deliver(&out)?;
    if let Some(rep) = otel_report {
        otlp::export_report(
            cli.otel_endpoint.as_deref(),
            Duration::from_secs(cli.timeout.max(1)),
            &rep,
            &f.assets,
        )?;
    }
    Ok(code)
}

/// Run the command, after the network policy is in place.
fn run(mut cli: Cli, timeout: Duration) -> Result<ExitCode> {
    match &cli.command {
        Some(Cmd::Index {
            product,
            version,
            source,
            json,
        }) => {
            let text = if source.starts_with("http://") || source.starts_with("https://") {
                let body = push::get_json(source, timeout)?;
                String::from_utf8(body).context("index JSON is not UTF-8")?
            } else {
                std::fs::read_to_string(source).with_context(|| format!("reading {source}"))?
            };
            let out = index_query::query_data(&text, product, version.as_deref())?;
            if *json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("{}", index_query::summary(&out));
            }
            Ok(ExitCode::SUCCESS)
        }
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
        Some(Cmd::Mcp) => {
            mcp::serve()?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Verify {
            pack,
            key,
            pq_key,
            assessor_key,
            assessor_pq_key,
            transparency,
            transparency_key,
            transparency_pq_key,
            policy,
            live,
        }) => {
            let f =
                std::fs::File::open(pack).with_context(|| format!("reading {}", pack.display()))?;
            let transparency_bytes = match transparency {
                Some(path) => Some(read_limited(path, transparency::MAX_FILE)?),
                None => None,
            };
            let policy_doc = match policy {
                Some(path) => Some(policy::load(&read_limited(path, policy::MAX_FILE)?)?),
                None => None,
            };
            let mut v = verify::verify_with(
                std::io::BufReader::new(f),
                key.as_deref(),
                pq_key.as_deref(),
                assessor_key.as_deref(),
                assessor_pq_key.as_deref(),
                transparency_bytes.as_deref().map(|b| {
                    (
                        b,
                        transparency_key.as_deref(),
                        transparency_pq_key.as_deref(),
                    )
                }),
                &verify::LIMITS,
            )
            .with_context(|| format!("{} is not an evidence pack", pack.display()))?;
            if *live {
                if !v.verified {
                    v.live = Some(live::LiveOut {
                        passed: false,
                        checked: 0,
                        matched: 0,
                        targets: Vec::new(),
                    });
                    v.problems
                        .push("live: refusing to probe targets in an unverified pack".into());
                } else if !cli.online {
                    v.live = Some(live::LiveOut {
                        passed: false,
                        checked: 0,
                        matched: 0,
                        targets: Vec::new(),
                    });
                    v.problems.push("live: --live requires --online".into());
                } else {
                    CONTACT_LINE.store(true, std::sync::atomic::Ordering::Relaxed);
                    match &v.attestation {
                        Some(att) => {
                            let (out, problems) =
                                live::reverify(&att.targets, Duration::from_secs(5))?;
                            v.live = Some(out);
                            v.problems.extend(problems);
                        }
                        None => {
                            v.live = Some(live::LiveOut {
                                passed: false,
                                checked: 0,
                                matched: 0,
                                targets: Vec::new(),
                            });
                            v.problems.push(
                                "live: --live needs an attestation.json with subject.targets"
                                    .into(),
                            );
                        }
                    }
                }
            }
            if let Some(p) = &policy_doc {
                let problems = policy::evaluate(p, &v, now() as i64);
                let passed = problems.is_empty() && v.verified && v.problems.is_empty();
                v.problems.extend(problems);
                v.policy = Some(policy::PolicyOut {
                    format: p.format.clone(),
                    passed,
                });
            }
            v.verified = v.verified && v.problems.is_empty();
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
                    let mut value = serde_json::to_value(&o)?;
                    if let Some(r) = redact::active() {
                        r.json(&mut value);
                    }
                    format!("{}\n", serde_json::to_string_pretty(&value)?)
                }
                _ => {
                    let mut st = ui::Style::detect(cli.color(), cli.style);
                    st.verbose = cli.verbose;
                    let mut text = verify::render(&v, &pack.display().to_string(), &st);
                    if let Some(r) = redact::active() {
                        text = r.text(&text);
                    }
                    text
                }
            };
            cli.deliver(&out)?;
            Ok(ExitCode::from(if v.verified { 0 } else { 2 }))
        }
        Some(Cmd::VerifyReport { file, key, pq_key }) => {
            let v = sign::verify_file(file, key.as_deref(), pq_key.as_deref())?;
            let out = match cli.format() {
                Format::Json => {
                    #[derive(serde::Serialize)]
                    struct Out<'a> {
                        tool: &'static str,
                        version: &'static str,
                        file: String,
                        #[serde(flatten)]
                        verdict: &'a sign::Verdict,
                    }
                    let o = Out {
                        tool: "pq-doctor",
                        version: env!("CARGO_PKG_VERSION"),
                        file: file.display().to_string(),
                        verdict: &v,
                    };
                    let mut value = serde_json::to_value(&o)?;
                    if let Some(r) = redact::active() {
                        r.json(&mut value);
                    }
                    format!("{}\n", serde_json::to_string_pretty(&value)?)
                }
                _ => {
                    let mut st = ui::Style::detect(cli.color(), cli.style);
                    st.verbose = cli.verbose;
                    let mut text = sign::render(&v, &file.display().to_string(), &st);
                    if let Some(r) = redact::active() {
                        text = r.text(&text);
                    }
                    text
                }
            };
            cli.deliver(&out)?;
            Ok(ExitCode::from(if v.verified { 0 } else { 2 }))
        }
        Some(Cmd::Keys { paths, .. }) => {
            let mut scan = keys::scan(paths)?;
            nist::annotate_findings(&mut scan.findings);
            let footer = keys::footer(&scan);
            emit(&cli, "keys", scan.findings, &footer, &heal::Os::detect())
        }
        Some(Cmd::Blockchain { paths, probe, .. }) => {
            if let Some(kind) = probe {
                let findings = blockchain::probe(kind)?;
                let footer = format!(
                    "Ran the local {kind} signing probe offline with a throwaway key in a temporary directory. Only the signature algorithm is graded; wallet key custody, consensus rules and live transaction security are outside this command."
                );
                emit(&cli, "blockchain", findings, &footer, &heal::Os::detect())
            } else {
                let scan = blockchain::scan(paths)?;
                let footer = blockchain::footer(&scan);
                emit(
                    &cli,
                    "blockchain",
                    scan.findings,
                    &footer,
                    &heal::Os::detect(),
                )
            }
        }
        Some(Cmd::Signatures {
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
                let text = read_text_limited(f, 64 << 20)?;
                all.extend(target::targets_from_list(&text));
            }
            if all.is_empty() {
                anyhow::bail!("nothing to probe: give targets or --file");
            }
            cli.declared_targets = declared_targets(&all);
            for t in &all {
                match target::parse_target(t) {
                    Ok(mut x) => {
                        x.sni = sni.clone();
                        parsed.push(x);
                    }
                    Err(e) => findings.push(
                        Finding::new(t.clone(), Status::Unknown, format!("{e:#}"))
                            .with_check("tls-signature"),
                    ),
                }
            }
            let why = net::Why::Target("signatures");
            net::refuse_targets(parsed.iter().map(|t| (t.host.as_str(), t.port)), why)?;
            net::set_purpose(why);
            cli.default_asset(identity::probe_asset(all.len(), &parsed));
            if let Some(r) = pace.rate {
                net::set_rate(r);
            }
            let spin = progress::start("Probing signatures", spin_color(cli.color));
            findings.extend(signatures::probe_all(
                &parsed,
                timeout,
                usize::from(*parallel),
            ));
            drop(spin);
            nist::annotate_findings(&mut findings);
            emit(
                &cli,
                "signatures",
                findings,
                SIGNATURES_FOOTER,
                &heal::Os::Remote,
            )
        }
        Some(Cmd::Diff {
            before,
            after,
            fail_on_new,
        }) => {
            let mut b = diff::load(before)?;
            let mut a = diff::load(after)?;
            if let Some(r) = redact::active() {
                diff::redact(&mut b, r);
                diff::redact(&mut a, r);
            }
            let d = diff::build(b, a);
            let out = match cli.format() {
                Format::Json => cli.json(&d)?,
                Format::Markdown => diff::markdown(&d),
                Format::Prometheus => prometheus::diff(&d),
                Format::Table => {
                    let mut st = ui::Style::detect(cli.color(), cli.style);
                    st.verbose = cli.verbose;
                    diff::table(&d, &st)
                }
                _ => unreachable!("format checked in resolve"),
            };
            cli.deliver(&out)?;
            let code = if *fail_on_new && d.summary.needs_attention > 0 {
                2
            } else {
                0
            };
            if otlp::configured(cli.otel_endpoint.as_deref()) {
                otlp::export_diff(
                    cli.otel_endpoint.as_deref(),
                    Duration::from_secs(cli.timeout.max(1)),
                    &d,
                )?;
            }
            Ok(ExitCode::from(code))
        }
        Some(Cmd::Merge {
            sources,
            all,
            group_by,
            ..
        }) => merge(&cli, sources, *all, group_by),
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
                    let has_labels = !cli.asset_labels.is_empty()
                        || cli.supplier.is_some()
                        || cli.owner.is_some()
                        || cli.environment.is_some();
                    if cli.asset.is_some() || has_labels {
                        anyhow::bail!(
                            "a saved report is sent as it is: give --asset and the label flags when you save it, not to push --file"
                        );
                    }
                    if redact::active().is_some() {
                        anyhow::bail!(
                            "a saved report is sent as it is: give --redact when you save it, not to push --file"
                        );
                    }
                    let mut report = push::read_file(f)?;
                    if cli.sign_key.is_some() {
                        let mut v: serde_json::Value = crate::jsoncheck::parse(&report.json)
                            .with_context(|| format!("{} is not JSON", f.display()))?;
                        cli.sign_value(&mut v)?;
                        report.json = serde_json::to_vec(&v)?;
                    }
                    report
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
                    let json = if cli.sign_key.is_some() {
                        let mut v = serde_json::to_value(&r)?;
                        cli.sign_value(&mut v)?;
                        serde_json::to_vec(&v)?
                    } else {
                        serde_json::to_vec(&r)?
                    };
                    push::Report {
                        asset: r.identity.asset.clone(),
                        json,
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
        Some(Cmd::PushAttestation {
            url,
            file,
            transparency,
            ca,
            ..
        }) => {
            let url = push::Url::parse(url)?;
            // Policy, token and CA before reading the files.
            push::preflight(&url)?;
            let token = push::token()?;
            let cfg = push::tls_config(ca.as_deref())?;
            if cli.asset.is_some()
                || !cli.asset_labels.is_empty()
                || cli.supplier.is_some()
                || cli.owner.is_some()
                || cli.environment.is_some()
            {
                anyhow::bail!(
                    "a signed attestation pack is sent as it is: set --asset and labels when you run `pq-doctor attest`, not here"
                );
            }
            if redact::active().is_some() {
                anyhow::bail!(
                    "a signed attestation pack is sent as it is: use --redact when you run `pq-doctor attest`, not here"
                );
            }
            let pack = push::read_attestation_file(file)?;
            let statement = match transparency {
                Some(path) => Some(push::read_transparency_file(path)?),
                None => None,
            };
            let filename = if file == std::path::Path::new("-") {
                "attestation.zip".to_string()
            } else {
                file.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("attestation.zip")
                    .to_string()
            };
            let done = push::upload_attestation(
                &url,
                &cfg,
                &token,
                &push::UploadPack {
                    bytes: &pack,
                    filename: &filename,
                    transparency: statement.as_deref(),
                },
                timeout,
                &std::thread::sleep,
            )?;
            let out = if cli.format() == Format::Json {
                let o = serde_json::json!({
                    "status": done.outcome.name(),
                    "http_status": done.http_status,
                    "attestation_id": done.public_id,
                    "attestation_status": done.status,
                    "url_host": url.host,
                });
                format!("{}\n", serde_json::to_string_pretty(&o)?)
            } else {
                let status = match done.outcome {
                    push::Outcome::Created => "accepted",
                    push::Outcome::Duplicate => "duplicate: already stored",
                };
                let details = [done.status.clone(), done.public_id.clone()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                if details.is_empty() {
                    format!("Uploaded attestation to {} ({status})\n", url.host)
                } else {
                    format!(
                        "Uploaded attestation to {} ({status}, {})\n",
                        url.host,
                        details.join(", ")
                    )
                }
            };
            cli.deliver(&out)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Http {
            url,
            request,
            head,
            data,
            headers,
            location,
            groups,
            cacert,
            sni,
            connect_timeout,
            max_time,
            fail,
        }) => {
            let opts = http::Options {
                url: url.clone(),
                request: request.clone(),
                head: *head,
                data: data.clone(),
                headers: headers.clone(),
                location: *location,
                groups: groups.clone(),
                cacert: cacert.clone(),
                sni: sni.clone(),
                connect_timeout: *connect_timeout,
                max_time: *max_time,
                fail: *fail,
                json: cli.json || cli.format() == Format::Json,
                output: cli.output.clone(),
                verbose: cli.verbose,
                color: cli.color(),
                online: cli.online,
            };
            Ok(http::run(&opts))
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
                let text = read_text_limited(f, 64 << 20)?;
                all.extend(target::targets_from_list(&text));
            }
            if all.is_empty() {
                anyhow::bail!("nothing to probe: give targets or --file");
            }
            cli.declared_targets = declared_targets(&all);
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
        Some(Cmd::Cluster {
            namespaces,
            exclude_namespaces,
            all_ports,
            no_ingresses,
            parallel,
            pace,
            cleanup,
            ..
        }) => {
            let o = cluster_options(&cli);
            if *cleanup {
                let out = cluster::cleanup_all(&o)?;
                print!("{out}");
                return Ok(ExitCode::SUCCESS);
            }
            // The API server, from the local kubeconfig, before anything is sent.
            let (host, port) = cluster::api_server(&o)?;
            let why = net::Why::Target("Kubernetes API, through kubectl");
            net::gate().allow(&host, port, why)?;
            let args = cluster::job_args(
                namespaces,
                exclude_namespaces,
                *all_ports,
                *no_ingresses,
                *parallel,
                pace.rate,
                cli.timeout.max(1),
                cli.profile,
            );
            let spin = progress::start("Running pq-doctor in the cluster", spin_color(cli.color));
            let run = cluster::run(&o, &args);
            drop(spin);
            let run = run?;
            let report = cluster::parse_report(&run.logs)
                .with_context(|| format!("the in-cluster run exited with {}", run.exit))?;
            for c in report.contacted {
                net::gate().record(net::Contact {
                    why: format!("from the cluster: {}", c.why),
                    ..c
                });
            }
            if cli.wants_default_asset() {
                cli.default_asset(report.asset);
            }
            emit(&cli, "k8s", report.findings, FOOTER, &heal::Os::Remote)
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
            routes_json,
            gateways_json,
            gateway_routes_json,
            ..
        }) => {
            let from_files = services_json.is_some()
                || ingresses_json.is_some()
                || routes_json.is_some()
                || gateways_json.is_some()
                || gateway_routes_json.is_some();
            if let Some(r) = pace.rate {
                net::set_rate(r);
            }
            let filter = k8s::Filter {
                namespaces: namespaces.clone(),
                exclude_namespaces: exclude_namespaces.clone(),
                all_ports: *all_ports,
            };
            let read = |p: &PathBuf| -> Result<serde_json::Value> { read_json(p) };
            let mut d = k8s::Discovery::default();
            let mut scoped: Option<Vec<String>> = None;
            if !from_files {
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
            if from_files {
                if let Some(p) = services_json {
                    k8s::services(&read(p)?, &filter, &mut d);
                }
                if let Some(p) = ingresses_json {
                    if !no_ingresses {
                        k8s::ingresses(&read(p)?, &filter, &mut d);
                    }
                }
                if let Some(p) = routes_json {
                    if !no_ingresses {
                        k8s::routes(&read(p)?, &filter, &mut d);
                    }
                }
                if !no_ingresses {
                    if let Some(gw) = gateways_json {
                        let routes = gateway_routes_json
                            .as_ref()
                            .map(read)
                            .transpose()?
                            .unwrap_or_else(|| serde_json::json!({"items": []}));
                        k8s::gateways(&read(gw)?, &routes, &filter, &mut d);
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
            engine,
            no_exec: true,
            ..
        }) => {
            let engine = docker::Engine::pick(*engine, &docker::on_path);
            let spin = progress::start("Looking for containers", spin_color(cli.color));
            let findings = docker::audit_no_exec(engine, containers);
            drop(spin);
            let footer = format!(
                "{FOOTER}\n--no-exec: each container's filesystem was read from the host ({} export); nothing ran inside it. \
                 Rows are inferred from library and runtime versions: no handshakes inside, and listening services aren't checked.",
                engine.cli()
            );
            emit(&cli, "docker", findings?, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Swarm {
            services,
            swarm_host,
            all_ports,
            parallel,
            pace,
            services_json,
            ..
        }) => {
            let (host, node, inspect) = match services_json {
                Some(f) => {
                    let host = swarm_host
                        .clone()
                        .context("--services-json needs --swarm-host <a node's address>")?;
                    (host, None, read_json(f)?)
                }
                None => {
                    let (node, v) = swarm::list(services)?;
                    let remote = docker::remote_daemon_here().map(|(h, _)| h);
                    let host = swarm::probe_host(swarm_host.as_deref(), remote.as_deref(), &node)?;
                    (host, Some(node), v)
                }
            };
            if cli.wants_default_asset() {
                cli.default_asset(Some(swarm::asset(node.as_ref(), &host)));
            }
            let mut d = swarm::Discovery::default();
            swarm::services(&inspect, &host, *all_ports, &mut d);
            let findings =
                probe_discovered(&cli, &d.targets, "swarm", pace.rate, *parallel, timeout)?;
            let mut footer = format!("{FOOTER}\nPublished ports were probed on {host}.");
            footer.push_str(&skipped_note(
                &d.skipped,
                "published port",
                "; --all-ports tries TLS on them",
            ));
            if !d.unpublished.is_empty() {
                footer.push_str(&format!(
                    "\nNo published port (overlay networks only, not reachable from here): {}. `pq-doctor docker` on the nodes audits their containers.",
                    d.unpublished.join(", ")
                ));
            }
            emit(&cli, "swarm", findings, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Nomad {
            namespace,
            all_ports,
            parallel,
            pace,
            services_json,
            ..
        }) => {
            let mut d = nomad::Discovery::default();
            let mut api_addr = None;
            if services_json.is_empty() {
                let addr = nomad::addr_from_env()?;
                let why = net::Why::Target("Nomad API");
                net::refuse_targets([(addr.host.as_str(), addr.port)], why)?;
                net::set_purpose(why);
                let api = nomad::Api::from_env(addr.clone(), timeout)?;
                let ns = namespace
                    .clone()
                    .or_else(|| {
                        std::env::var("NOMAD_NAMESPACE")
                            .ok()
                            .filter(|n| !n.is_empty())
                    })
                    .unwrap_or_else(|| "*".into());
                let spin = progress::start("Listing Nomad services", spin_color(cli.color));
                let found = nomad::discover(&|p| api.get(p), &ns, *all_ports, &mut d);
                drop(spin);
                found?;
                api_addr = Some(addr);
            } else {
                for f in services_json {
                    nomad::registrations(&read_json(f)?, *all_ports, &mut d)
                        .with_context(|| format!("{}", f.display()))?;
                }
            }
            if cli.wants_default_asset() {
                let region = std::env::var("NOMAD_REGION").ok();
                cli.default_asset(nomad::asset(
                    region.as_deref().filter(|_| api_addr.is_some()),
                    api_addr.as_ref(),
                    &d,
                ));
            }
            let findings =
                probe_discovered(&cli, &d.targets, "nomad", pace.rate, *parallel, timeout)?;
            let mut footer = FOOTER.to_string();
            footer.push_str(&skipped_note(
                &d.skipped,
                "registration",
                "; --all-ports tries TLS on them",
            ));
            footer.push_str("\nServices Nomad registers in Consul (provider = \"consul\") are in Consul's catalog, not Nomad's.");
            emit(&cli, "nomad", findings, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Ecs {
            clusters,
            region,
            from_json,
            no_probe,
            parallel,
            pace,
            ..
        }) => {
            let mut data = ecs::Data::default();
            if from_json.is_empty() {
                ecs::preflight(net::gate())?;
                let region = ecs::region(region.as_deref())?;
                let spin = progress::start("Listing ECS services", spin_color(cli.color));
                let fetched = ecs::fetch(&region, clusters);
                drop(spin);
                data = fetched?;
            } else {
                for f in from_json {
                    data.ingest(&read_json(f)?)
                        .with_context(|| format!("{}", f.display()))?;
                }
            }
            let a = ecs::analyse(&data);
            if cli.wants_default_asset() {
                cli.default_asset(ecs::asset(&a));
            }
            let mut findings = a.rows.clone();
            if !no_probe {
                findings.extend(probe_discovered(
                    &cli, &a.targets, "ecs", pace.rate, *parallel, timeout,
                )?);
            }
            let mut footer = format!(
                "{FOOTER}\nTLS policy rows are judged from each listener's SSL policy name (AWS's PQ policies have PQ in the name); they need no connection."
            );
            footer.push_str(&skipped_note(&a.skipped, "listener", ""));
            if !a.no_lb.is_empty() {
                footer.push_str(&format!(
                    "\nNo load balancer (not reachable from here): {}. `pq-doctor image` reads their task images.",
                    a.no_lb.join(", ")
                ));
            }
            if !a.classic.is_empty() {
                footer.push_str(&format!(
                    "\nBehind a Classic Load Balancer (not covered; probe its DNS name with `pq-doctor probe`): {}.",
                    a.classic.join(", ")
                ));
            }
            for n in &a.notes {
                footer.push('\n');
                footer.push_str(n);
            }
            emit(&cli, "ecs", findings, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Cloud {
            provider,
            regions,
            all_regions,
            project,
            subscription,
            from_json,
            probe,
            parallel,
            pace,
            ..
        }) => {
            cloud_flags(*provider, regions, *all_regions, project, subscription)?;
            let a = if from_json.is_empty() {
                let spin = progress::start(
                    &format!("Listing {} resources", provider.word()),
                    spin_color(cli.color),
                );
                let fetched = cloud_fetch(
                    *provider,
                    regions,
                    *all_regions,
                    project.as_deref(),
                    subscription.as_deref(),
                );
                drop(spin);
                fetched?
            } else {
                cloud_from_files(*provider, from_json)?
            };
            if let Some(r) = redact::active() {
                for n in &a.names {
                    r.learn_name(n);
                }
            }
            if cli.wants_default_asset() {
                cli.default_asset(a.account.clone());
            }
            let _ = cli.scope_labels.set(a.labels(*provider));
            let mut findings = a.rows.clone();
            if *probe {
                findings.extend(probe_discovered(
                    &cli,
                    &a.targets,
                    "cloud --probe",
                    pace.rate,
                    *parallel,
                    timeout,
                )?);
            }
            let mut footer = format!(
                "{FOOTER}\nCloud rows are judged from each resource's TLS settings, data-at-rest/key-custody metadata and the provider's documentation; they need no connection{}.",
                if *probe {
                    ""
                } else {
                    " (--probe also connects to the public endpoints)"
                }
            );
            if a.rows.is_empty() {
                footer.push_str(&format!(
                    "\nNothing to judge: no TLS-terminating resources or certificates in the {}.",
                    if from_json.is_empty() {
                        "account"
                    } else {
                        "input"
                    }
                ));
            }
            for n in &a.notes {
                footer.push('\n');
                footer.push_str(n);
            }
            emit(&cli, provider.scope(), findings, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Mesh {
            namespaces,
            from_json,
            ..
        }) => {
            let mut o = mesh::Objects::default();
            let mut looked = vec![];
            if from_json.is_empty() {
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
                let api = k8s::InCluster::from_env(timeout)?;
                looked = mesh_namespaces(namespaces);
                for n in mesh::discover(&|p| api.get(p), &looked, &mut o)? {
                    progress::note(&n);
                }
                if cli.wants_default_asset() {
                    let (asset, note) = api.cluster_asset();
                    if let Some(n) = note {
                        progress::note(&n);
                    }
                    cli.default_asset(Some(asset));
                }
            } else {
                for f in from_json {
                    o.ingest(&read_json(f)?);
                }
                if cli.wants_default_asset() {
                    cli.default_asset(k8s::context_asset(k8s::current_context().as_deref()));
                }
            }
            let findings = mesh::findings(&o, &looked);
            let footer = format!(
                "{FOOTER}\nMesh rows are inferred from the control plane's version and configuration: east-west mTLS between pods isn't probed."
            );
            emit(&cli, "mesh", findings, &footer, &heal::Os::Remote)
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
            engine,
            image,
            binary,
            ..
        }) => {
            let opts = docker::Options {
                engine: docker::Engine::pick(*engine, &docker::on_path),
                containers: containers.clone(),
                offline: !cli.online,
                timeout_secs: cli.timeout.max(1),
                image: image.clone(),
                binary: binary.clone(),
            };
            let spin = progress::start("Looking for containers", spin_color(cli.color));
            let found = docker::audit(&opts);
            drop(spin);
            let (findings, note) = found?;
            let mut footer = FOOTER.to_string();
            if opts.engine != docker::Engine::Docker {
                footer.push_str(&format!("\nEngine: {}.", opts.engine.cli()));
            }
            if let Some(n) = note {
                footer.push('\n');
                footer.push_str(&n);
            }
            emit(&cli, "docker", findings, &footer, &heal::Os::Remote)
        }
        Some(Cmd::Heal { from, .. }) => {
            let (mut findings, os) = match from {
                Some(p) => {
                    let raw = read_limited(p, 64 << 20)?;
                    let report: ReportIn =
                        crate::jsoncheck::from_slice(&raw).with_context(|| {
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
            profile::apply(&mut findings, cli.profile, &os);
            heal::attach(&mut findings, &os);
            if let Some(r) = redact::active() {
                r.findings(&mut findings);
            }
            let coverage = Coverage::of(&findings);
            mark_declared(&mut findings, &cli.declared_targets);
            report::assign_ids(&mut findings);
            let unreachable = unreachable_targets(&cli.declared_targets, &findings);
            let gate = evaluate_gate(
                cli.strict,
                cli.strict_partial,
                cli.min_coverage,
                cli.allow_unreachable,
                &unreachable,
                &findings,
                &coverage,
            );
            let code = ExitCode::from(if gate_requested(&cli) {
                gate.exit_code
            } else {
                0
            });
            let gate_lines = if gate_requested(&cli) && cli.format() == Format::Table {
                gate_lines(&gate, &unreachable, &findings, &coverage, "heal")
            } else {
                Vec::new()
            };
            let otel_report = if otlp::configured(cli.otel_endpoint.as_deref()) {
                Some(cli.report("heal", findings.clone(), coverage, None))
            } else {
                None
            };
            let out = match cli.format() {
                Format::Markdown | Format::Sarif | Format::Prometheus => {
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
                    cli.json(&r)?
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
                    let mut s = format!(
                        "{}{}",
                        ui::heal_header(&findings, &coverage, &st),
                        heal::render(&findings, &st, cli.brief)
                    );
                    if !gate_lines.is_empty() {
                        while s.ends_with("\n\n\n") {
                            s.pop();
                        }
                        if !s.ends_with('\n') {
                            s.push('\n');
                        }
                        if !s.ends_with("\n\n") {
                            s.push('\n');
                        }
                        for line in &gate_lines {
                            s.push_str(&format!("  {line}\n"));
                        }
                    }
                    s
                }
            };
            cli.deliver(&out)?;
            if let Some(rep) = otel_report {
                otlp::export_report(
                    cli.otel_endpoint.as_deref(),
                    Duration::from_secs(cli.timeout.max(1)),
                    &rep,
                    &[],
                )?;
            }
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
        Some(Cmd::Code {
            path, diff, write, ..
        }) => {
            let code_index = fetch_code_index(&cli, timeout);
            let spin = progress::start("Auditing source code", spin_color(cli.color));
            let scan = code::scan_with_index(path, code_index.as_ref());
            drop(spin);
            let mut scan = scan?;
            if *diff {
                let st_err = ui::Style::detect_stderr(cli.color(), cli.style);
                eprint!(
                    "{}",
                    ui::header(&ui::subtitle("code", scan.findings.len()), &st_err)
                );
                let out = if scan.fixes.is_empty() {
                    "No safe fixes found.\n".to_string()
                } else {
                    let raw = code::render_diff(&scan.root, &scan.fixes);
                    let st = ui::Style::detect(cli.color(), cli.style);
                    code::colorize_diff(&raw, &st)
                };
                cli.deliver(&out)?;
                if !scan.fixes.is_empty() {
                    print_fix_notes(&cli, &scan.fixes);
                }
                return Ok(ExitCode::SUCCESS);
            }
            let mut note = String::new();
            let mut header_printed = false;
            if *write {
                if scan.fixes.is_empty() {
                    note = "No safe fixes to apply.".into();
                } else {
                    if cli.format() == Format::Table && !cli.cbom {
                        let st_err = ui::Style::detect_stderr(cli.color(), cli.style);
                        eprint!(
                            "{}",
                            ui::header(&ui::subtitle("code", scan.findings.len()), &st_err)
                        );
                        header_printed = true;
                    }
                    print_fix_notes(&cli, &scan.fixes);
                    let n = scan.fixes.len();
                    let changed = code::apply_fixes(&scan.root, &scan.fixes)?;
                    note = format!(
                        "Applied {n} safe fix(es) in {} file(s): {}.",
                        changed.len(),
                        changed.join(", ")
                    );
                    let spin = progress::start("Re-auditing source code", spin_color(cli.color));
                    let rescanned = code::scan_with_index(&scan.root, code_index.as_ref());
                    drop(spin);
                    scan = rescanned?;
                }
            }
            if cli.wants_default_asset() {
                if let Some(name) = scan.root.file_name().and_then(|n| n.to_str()) {
                    cli.default_asset(Some(name.to_string()));
                }
            }
            let mut footer = scan.footer.clone();
            if !note.is_empty() {
                footer.push('\n');
                footer.push_str(&note);
            }
            let summary = Some(Summary {
                lines: Vec::new(),
                json: scan.counts.clone(),
            });
            emit_with_opts(
                &cli,
                "code",
                scan.findings,
                &footer,
                &heal::Os::Remote,
                summary,
                None,
                !header_printed,
            )
        }
        Some(Cmd::Audit {
            path,
            targets,
            no_host,
            ..
        }) => {
            let AuditOutcome {
                findings,
                footer,
                root_asset,
                counts,
                ..
            } = collect_audit(&cli, path, targets, *no_host, timeout, "audit target")?;
            if *no_host && cli.wants_default_asset() {
                if let Some(name) = root_asset {
                    cli.default_asset(Some(name));
                }
            }
            cli.declared_targets = declared_targets(targets);
            let summary = Some(Summary {
                lines: Vec::new(),
                json: counts.unwrap_or(serde_json::Value::Null),
            });
            emit_with_opts(
                &cli,
                "audit",
                findings,
                &footer,
                &heal::Os::detect(),
                summary,
                None,
                true,
            )
        }
        Some(Cmd::Bundle {
            path,
            targets,
            no_host,
            ..
        }) => bundle_like(&cli, path, targets, *no_host, timeout, None, None),
        Some(Cmd::Attest {
            path,
            targets,
            no_host,
            valid_days,
            nonce,
            cloud,
            cloud_json,
            ..
        }) => bundle_like(
            &cli,
            path,
            targets,
            *no_host,
            timeout,
            Some(bundle::AttestationSpec {
                valid_days: *valid_days,
                nonce: nonce.as_deref(),
            }),
            (*cloud).map(|p| (p, cloud_json.as_slice())),
        ),
        Some(Cmd::Countersign {
            pack,
            key,
            pq_key,
            assessor,
            statement,
        }) => {
            let output = cli.output.as_deref().expect("validated in resolve");
            let res = assessor::countersign_pack(
                pack,
                key.as_deref(),
                pq_key.as_deref(),
                cli.sign_key.as_deref().expect("validated in resolve"),
                cli.sign_pq_key.as_deref().expect("validated in resolve"),
                assessor.as_deref(),
                statement.as_deref(),
            )?;
            write_private(output, &res.bytes)
                .with_context(|| format!("writing {}", output.display()))?;
            eprintln!(
                "Wrote {} ({} bytes, assessor countersignature by {}{})",
                output.display(),
                res.bytes.len(),
                res.fingerprint,
                if res.pq_fingerprint.is_some() {
                    " + ML-DSA-65"
                } else {
                    ""
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Transparency {
            pack,
            key,
            pq_key,
            status,
            log,
            reason,
        }) => {
            let output = cli.output.as_deref().expect("validated in resolve");
            let res = transparency::issue_pack(
                pack,
                key.as_deref(),
                pq_key.as_deref(),
                status,
                log.as_deref(),
                reason.as_deref(),
                cli.sign_key.as_deref().expect("validated in resolve"),
                cli.sign_pq_key.as_deref().expect("validated in resolve"),
            )?;
            write_private(output, &res.bytes)
                .with_context(|| format!("writing {}", output.display()))?;
            eprintln!(
                "Wrote {} ({} bytes, transparency statement '{}' signed by {}{})",
                output.display(),
                res.bytes.len(),
                status,
                res.fingerprint,
                if res.pq_fingerprint.is_some() {
                    " + ML-DSA-65"
                } else {
                    ""
                }
            );
            Ok(ExitCode::SUCCESS)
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

    #[test]
    fn gate_truth_table_matches_the_docs() {
        use crate::report::Status;
        let declared_unknown = || {
            let mut f = Finding::new("tls bad.example:443", Status::Unknown, "closed");
            f.declared = true;
            f
        };
        let unreachable = vec![Unreachable {
            name: "bad.example:443".into(),
            reason: "closed".into(),
            text: "connection closed before any TLS reply".into(),
            detail: "TLS handshake failed: connection closed before any TLS reply".into(),
        }];
        type GateCase<'a> = (&'a str, Vec<Finding>, Vec<Unreachable>, [u8; 4]);
        let cases: [GateCase; 6] = [
            (
                "ready",
                vec![Finding::new("tls a:443", Status::Pq, "ok")],
                vec![],
                [0, 0, 0, 0],
            ),
            (
                "partly ready",
                vec![
                    Finding::new("tls a:443", Status::Pq, "ok"),
                    Finding::new("tls b:443", Status::Partial, "partly"),
                ],
                vec![],
                [0, 0, 2, 2],
            ),
            (
                "not PQ ready",
                vec![
                    Finding::new("tls a:443", Status::Pq, "ok"),
                    Finding::new("tls b:443", Status::NotPq, "classical"),
                ],
                vec![],
                [0, 2, 2, 2],
            ),
            (
                "unknown (declared target)",
                vec![
                    Finding::new("tls a:443", Status::Pq, "ok"),
                    declared_unknown(),
                ],
                unreachable.clone(),
                [0, 3, 3, 3],
            ),
            (
                "unknown (discovered by the scan)",
                vec![
                    Finding::new("tls a:443", Status::Pq, "ok"),
                    Finding::new("Listening services", Status::Unknown, "no rule"),
                ],
                vec![],
                [0, 0, 0, 0],
            ),
            (
                "info",
                vec![
                    Finding::new("tls a:443", Status::Pq, "ok"),
                    Finding::new("SSH keys", Status::Info, "note"),
                ],
                vec![],
                [0, 0, 0, 0],
            ),
        ];
        for (name, fs, un, want) in cases {
            let cov = Coverage::of(&fs);
            let got = [
                evaluate_gate(false, false, None, false, &un, &fs, &cov).exit_code,
                evaluate_gate(true, false, None, false, &un, &fs, &cov).exit_code,
                evaluate_gate(false, true, None, false, &un, &fs, &cov).exit_code,
                evaluate_gate(false, false, Some(100), false, &un, &fs, &cov).exit_code,
            ];
            assert_eq!(got, want, "{name}");
        }
        // Zero judged rows exit 3 for every gate, even with --allow-unreachable
        // when the unreachable reason is covered (dns/refused/timeout).
        let only_info = vec![Finding::new("SSH keys", Status::Info, "note")];
        let cov = Coverage::of(&only_info);
        let dns_unreachable = vec![Unreachable {
            name: "bad.example:443".into(),
            reason: "dns".into(),
            text: "DNS lookup failed".into(),
            detail: "resolving bad.example: failed".into(),
        }];
        let g = evaluate_gate(true, false, None, true, &dns_unreachable, &only_info, &cov);
        assert_eq!((g.result.as_str(), g.exit_code), ("nothing_judged", 3));
        let g = evaluate_gate(true, false, None, true, &unreachable, &only_info, &cov);
        assert_eq!((g.result.as_str(), g.exit_code), ("could_not_test", 3));
        // One ready row plus an allowed unreachable target passes.
        let mixed = vec![
            Finding::new("tls a:443", Status::Pq, "ok"),
            declared_unknown(),
        ];
        let cov = Coverage::of(&mixed);
        let g = evaluate_gate(true, false, None, true, &dns_unreachable, &mixed, &cov);
        assert_eq!((g.result.as_str(), g.exit_code), ("pass", 0));
        assert!(g.allowed_unreachable);
        assert_eq!(g.unreachable[0].reason, "dns");
        assert_eq!(g.flags, ["strict"]);
        assert!(g.failed_rows.is_empty());
    }

    #[test]
    fn version_table_matches_index_measured_rows() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/index/results/latest.json"
        ))
        .expect("index/results/latest.json");
        let data: serde_json::Value = serde_json::from_str(&text).unwrap();
        let products = ["java", "go", "node", "openssl", "python", "ruby", "php"];
        let mut checked = 0;
        for r in data["results"].as_array().unwrap() {
            let key = r["key"].as_str().unwrap_or("");
            let product = key.split('/').next().unwrap_or("");
            if !products.contains(&product) || r["role"] != "client" || r["config"] != "default" {
                continue;
            }
            let measured_ready = r["verdict"] == "ready";
            let line = r["version"].as_str().unwrap_or("");
            let decided = version_table::for_line(product, line)
                .map(|rule| {
                    let exact = r["version_exact"].as_str().unwrap_or("");
                    version_table::evaluate(product, line, exact).unwrap_or(rule.default_on)
                })
                .unwrap_or_else(|| {
                    // base_image products follow the image's OpenSSL version.
                    version_table::evaluate_version(
                        "openssl",
                        r["tls_library_version"].as_str().unwrap_or(""),
                    )
                    .unwrap_or(false)
                });
            assert_eq!(
                decided, measured_ready,
                "version table disagrees with index row {key}"
            );
            checked += 1;
        }
        assert!(checked >= 70, "checked only {checked} index rows");
        let java25 = version_table::for_line("java", "25").unwrap();
        assert_eq!(java25.first_ready_patch, Some("25.0.5"));
        assert!(java25.default_on);
    }

    #[test]
    fn node_version_table_verdicts_and_advice() {
        for (engine, ready) in [
            ("23", false),
            (">=23", false),
            ("^23.1.0", false),
            ("22.20.0", true),
            ("24", true),
        ] {
            assert_eq!(
                version_table::evaluate_version("node", engine).unwrap_or(false),
                ready,
                "{engine}"
            );
        }
        assert!(version_table::NODE_ADVICE.contains("22.20+"));
        assert!(version_table::base_image_note("php", "8.1")
            .unwrap()
            .contains("PHP 8.1 follows the image's OpenSSL: ready on OpenSSL 3.5+"));
        assert!(version_table::for_line("php", "8.1").is_none());
        assert!(version_table::GO_ADVICE.contains("1.24+"));
    }

    #[test]
    fn allow_unreachable_reason_table() {
        use crate::report::Status;
        let baseline = vec![Finding::new("tls a:443", Status::Pq, "ok")];
        let cov = Coverage::of(&baseline);
        for (reason, waived) in [
            ("dns", true),
            ("refused", true),
            ("timeout", true),
            ("closed", false),
            ("reset", false),
            ("not_tls", false),
            ("tls_alert", false),
            ("other", false),
        ] {
            let un = vec![Unreachable {
                name: "bad.example:443".into(),
                reason: reason.into(),
                text: "reason".into(),
                detail: "detail".into(),
            }];
            let no_flag = evaluate_gate(true, false, None, false, &un, &baseline, &cov);
            assert_eq!(no_flag.exit_code, 3, "{reason} without flag");
            assert_eq!(no_flag.result, "could_not_test", "{reason}");
            let flag = evaluate_gate(true, false, None, true, &un, &baseline, &cov);
            let want = if waived { 0 } else { 3 };
            assert_eq!(flag.exit_code, want, "{reason} with flag");
            if waived {
                assert_eq!(flag.result, "pass", "{reason}");
            } else {
                assert_eq!(flag.result, "could_not_test", "{reason}");
                let lines = gate_lines(&flag, &un, &baseline, &cov, "probe");
                assert!(
                    lines[0].contains("answered but gave no verdict")
                        && lines[0]
                            .contains("--allow-unreachable does not cover hosts that answered."),
                    "{reason}: {lines:?}"
                );
            }
        }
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
