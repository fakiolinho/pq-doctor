//! The network gate. Every outbound TCP connection (`tls::connect`) and
//! every child process started to reach the network (the outbound checks'
//! trace requests, `docker pull`) asks [`allow`] first, and the gate records
//! what it let through, for the contact line at the end of a run and the
//! `contacted` field of the JSON report.
//!
//! Two policies:
//!
//! - **default**: this machine, and the targets the user names (`probe`,
//!   `--domain`, `k8s`, `pcap --probe`); third-party contact (the outbound
//!   checks' trace endpoint, gh's API hosts, `docker pull`) only with
//!   `--online`.
//! - **air-gapped**: nothing but loopback and this host's own addresses,
//!   whatever the flags. Names other than `localhost` are not even looked
//!   up. Enabled by `network = "off"` in the machine-wide config file, by
//!   `PQ_DOCTOR_NETWORK=off`, or by `--airgapped`; no flag turns it off.

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Where the outbound checks fetch their trace from, unless `--trace-url`
/// or the config file's `trace_url` names another.
pub const DEFAULT_TRACE_URL: &str = "https://pq.cloudflareresearch.com/cdn-cgi/trace";

/// The environment variable that turns air-gapped mode on (`off`).
pub const ENV: &str = "PQ_DOCTOR_NETWORK";

/// The machine-wide config file: `/etc/pq-doctor/config.toml`, or
/// `%ProgramData%\pq-doctor\config.toml` on Windows.
pub fn machine_config_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("pq-doctor").join("config.toml")
    } else {
        PathBuf::from("/etc/pq-doctor/config.toml")
    }
}

/// What turned air-gapped mode on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AirGap {
    /// `network = "off"` in this file (or the file exists but can't be read:
    /// fail closed).
    Config(PathBuf),
    /// `PQ_DOCTOR_NETWORK=off`.
    Env,
    /// `--airgapped`.
    Flag,
}

impl fmt::Display for AirGap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            AirGap::Config(p) => write!(f, "{} (network = \"off\")", p.display()),
            AirGap::Env => write!(f, "{ENV}=off"),
            AirGap::Flag => write!(f, "--airgapped"),
        }
    }
}

/// Why a connection is made: what the contact line and the refusals say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// This machine only (`scan`'s local ports). Anything else is refused.
    Local,
    /// A target the user named: `probe`, `--domain`, `k8s`, `pcap --probe`.
    Target(&'static str),
    /// The outbound checks' trace request: third party, needs `--online`
    /// unless the trace URL is on this machine.
    Outbound,
    /// The TLS handshake with gh's API hosts: needs `--online`.
    Gh,
    /// `docker pull`: needs `--online`.
    Pull,
    /// `pq-doctor push`: the report to the fleet server the user named.
    /// A named target, like `probe`'s: no `--online` needed.
    Push,
    /// The Post-Quantum Index dataset fetch (`index`, `code --online`).
    /// A named target, like `probe`'s: no `--online` needed for `index`.
    Index,
    /// Optional OTLP/HTTP metrics export to the collector the user named.
    Otel,
}

impl Why {
    pub fn label(self) -> &'static str {
        match self {
            Why::Local => "this machine",
            Why::Target(s) => s,
            Why::Outbound => "outbound checks",
            Why::Gh => "gh API handshake",
            Why::Pull => "docker pull",
            Why::Push => "push",
            Why::Index => "Post-Quantum Index",
            Why::Otel => "OTLP metrics",
        }
    }
}

/// One contact outside this machine, as the JSON report lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub host: String,
    pub port: u16,
    pub why: String,
}

/// The trace endpoint the outbound checks fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub url: String,
    pub host: String,
    pub port: u16,
}

impl Trace {
    /// An `https://host[:port]/path` URL. Only HTTPS: the point is the TLS
    /// handshake.
    pub fn parse(url: &str) -> Result<Trace> {
        let url = url.trim();
        // The URL goes into the outbound checks' snippets (PHP, Node.js,
        // Python, Ruby, PowerShell) inside quotes: only URL characters.
        if let Some(c) = url.chars().find(|c| {
            !(c.is_ascii_graphic()
                && !matches!(
                    c,
                    '\'' | '"' | '`' | '\\' | '<' | '>' | '{' | '}' | '|' | '^'
                ))
        }) {
            bail!("trace URL {url:?}: {c:?} is not allowed in it");
        }
        let rest = url
            .strip_prefix("https://")
            .with_context(|| format!("trace URL {url:?} must start with https://"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            bail!("trace URL {url:?}: no user names or passwords");
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .with_context(|| format!("trace URL {url:?}: unclosed ["))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok(),
                None if after.is_empty() => Some(443),
                None => None,
            };
            (h.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()),
                None => (authority.to_string(), Some(443)),
            }
        };
        let port = port.with_context(|| format!("trace URL {url:?}: bad port"))?;
        if host.is_empty() || port == 0 {
            bail!("trace URL {url:?}: no host");
        }
        Ok(Trace {
            url: url.to_string(),
            host,
            port,
        })
    }

    /// `host:port`, as the evidence and the contact line show it.
    pub fn endpoint(&self) -> String {
        endpoint(&self.host, self.port)
    }

    pub fn is_default(&self) -> bool {
        self.url == DEFAULT_TRACE_URL
    }
}

impl Default for Trace {
    fn default() -> Self {
        Trace::parse(DEFAULT_TRACE_URL).expect("the default trace URL parses")
    }
}

/// `host:port`, with brackets around an IPv6 address.
pub fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The machine-wide config file's settings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Config {
    /// `network = "off"`.
    pub network_off: bool,
    /// `trace_url = "https://..."`.
    pub trace_url: Option<String>,
}

/// A tiny TOML subset: `key = "value"` lines, `#` comments, blank lines.
/// Unknown keys are ignored (a newer file on an older pq-doctor); a bad
/// `network` value is an error, never a silent "on".
pub fn parse_config(text: &str) -> Result<Config> {
    let mut c = Config::default();
    for (n, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .with_context(|| format!("line {}: expected key = \"value\"", n + 1))?;
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value);
        match key.trim() {
            "network" => {
                c.network_off = match value.to_ascii_lowercase().as_str() {
                    "off" => true,
                    "on" | "default" => false,
                    other => bail!(
                        "line {}: network = {other:?}: expected \"off\" or \"on\"",
                        n + 1
                    ),
                }
            }
            "trace_url" => c.trace_url = Some(value.to_string()),
            _ => {}
        }
    }
    Ok(c)
}

/// A `#` outside a quoted string starts a comment.
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, ch) in line.char_indices() {
        match (ch, quote) {
            ('"' | '\'', None) => quote = Some(ch),
            (c, Some(q)) if c == q => quote = None,
            ('#', None) => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Read the config file at `path`. `Ok(None)` when there is none. A file
/// that exists but can't be read turns air-gapped mode on (fail closed),
/// with a note.
fn read_config(path: &Path) -> Result<Option<Config>> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_config(&text)
            .map(Some)
            .with_context(|| format!("{}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            crate::progress::note(&format!(
                "pq-doctor: can't read {} ({e}); running air-gapped to be safe",
                path.display()
            ));
            Ok(Some(Config {
                network_off: true,
                trace_url: None,
            }))
        }
    }
}

/// The policy for this run, from the machine-wide config, the environment
/// and the flags, in that order of authority.
pub fn load(airgapped_flag: bool, online: bool, trace_url_flag: Option<&str>) -> Result<Gate> {
    let path = machine_config_path();
    let config = read_config(&path)?.unwrap_or_default();
    let env = std::env::var(ENV).ok();
    let airgap = decide(&path, &config, env.as_deref(), airgapped_flag)?;
    let trace = match trace_url_flag.or(config.trace_url.as_deref()) {
        Some(u) => Trace::parse(u)?,
        None => Trace::default(),
    };
    Gate::new(airgap, online, trace)
}

/// Which source, if any, turns air-gapped mode on. The config file wins:
/// nothing else can turn it off.
pub fn decide(
    path: &Path,
    config: &Config,
    env: Option<&str>,
    flag: bool,
) -> Result<Option<AirGap>> {
    if config.network_off {
        return Ok(Some(AirGap::Config(path.to_path_buf())));
    }
    match env.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("off") => return Ok(Some(AirGap::Env)),
        None | Some("" | "on" | "default") => {}
        Some(other) => bail!("{ENV}={other:?}: expected \"off\" (or unset)"),
    }
    Ok(flag.then_some(AirGap::Flag))
}

/// The policy and the contact log for one run.
#[derive(Debug, Default)]
pub struct Gate {
    pub airgap: Option<AirGap>,
    pub online: bool,
    pub trace: Trace,
    contacted: Mutex<Vec<Contact>>,
}

impl Gate {
    /// `--online` is an error under air-gap: it asks for exactly what the
    /// policy forbids.
    pub fn new(airgap: Option<AirGap>, online: bool, trace: Trace) -> Result<Gate> {
        if let (Some(src), true) = (&airgap, online) {
            bail!(
                "--online is refused: this machine is air-gapped by {src}. Air-gapped runs contact \
                 nothing but this machine; an outbound check can use a trace server on this machine \
                 (--trace-url https://127.0.0.1:8443/cdn-cgi/trace with `pq-doctor trace-server`)."
            );
        }
        Ok(Gate {
            airgap,
            online,
            trace,
            contacted: Mutex::new(Vec::new()),
        })
    }

    /// Why `host:port` may not be contacted for `why`, or `None` if it may.
    /// Never looks a name up.
    pub fn refusal(&self, host: &str, port: u16, why: Why) -> Option<String> {
        if is_local(host) {
            return None;
        }
        let what = format!("{} ({})", endpoint(host, port), why.label());
        if let Some(src) = &self.airgap {
            return Some(format!(
                "air-gapped by {src}: refusing {what}. Air-gapped runs connect only to this machine \
                 (loopback and its own addresses, as literal IPs or localhost) and look up no names"
            ));
        }
        match why {
            Why::Local => Some(format!(
                "refusing {what}: this step connects only to this machine"
            )),
            Why::Target(_) | Why::Push | Why::Index | Why::Otel => None,
            Why::Outbound | Why::Gh | Why::Pull if self.online => None,
            Why::Outbound | Why::Gh | Why::Pull => Some(format!(
                "refusing {what}: it needs --online (nothing leaves this machine without it)"
            )),
        }
    }

    /// Ask to contact `host:port`. Records the contact when it is outside
    /// this machine and allowed.
    pub fn allow(&self, host: &str, port: u16, why: Why) -> Result<()> {
        if let Some(r) = self.refusal(host, port, why) {
            bail!(r);
        }
        if !is_local(host) {
            let c = Contact {
                host: host.trim_matches(['[', ']']).to_string(),
                port,
                why: why.label().to_string(),
            };
            if let Ok(mut v) = self.contacted.lock() {
                if !v.contains(&c) {
                    v.push(c);
                }
            }
        }
        Ok(())
    }

    /// May the outbound checks fetch the trace URL? Doesn't record.
    pub fn outbound_allowed(&self) -> bool {
        self.refusal(&self.trace.host, self.trace.port, Why::Outbound)
            .is_none()
    }

    /// Record contacts made elsewhere (by pq-doctor inside a container).
    pub fn record(&self, c: Contact) {
        if let Ok(mut v) = self.contacted.lock() {
            if !v.contains(&c) {
                v.push(c);
            }
        }
    }

    pub fn contacted(&self) -> Vec<Contact> {
        self.contacted.lock().map(|v| v.clone()).unwrap_or_default()
    }

    /// The line every run ends with.
    pub fn contact_line(&self) -> String {
        let mut line = contact_line(&self.contacted());
        if let Some(src) = &self.airgap {
            line.push_str(&format!(" (air-gapped by {src})"));
        }
        line
    }
}

/// "Contacted: nothing outside this machine", or each contact with why.
pub fn contact_line(contacted: &[Contact]) -> String {
    if contacted.is_empty() {
        return "Contacted: nothing outside this machine".into();
    }
    let list: Vec<String> = contacted
        .iter()
        .map(|c| format!("{} ({})", endpoint(&c.host, c.port), c.why))
        .collect();
    format!("Contacted: {}", list.join(", "))
}

static GATE: OnceLock<Gate> = OnceLock::new();

/// Set this run's policy. Once; later calls are ignored.
pub fn install(g: Gate) {
    let _ = GATE.set(g);
}

/// This run's gate: the default policy, offline, until [`install`].
pub fn gate() -> &'static Gate {
    GATE.get_or_init(Gate::default)
}

static PURPOSE: Mutex<Why> = Mutex::new(Why::Local);
thread_local! {
    static THREAD_PURPOSE: Cell<Option<Why>> = const { Cell::new(None) };
}

/// What the command's connections are for, from here on (`probe`,
/// `--domain`, ...). The default is [`Why::Local`].
pub fn set_purpose(why: Why) {
    if let Ok(mut p) = PURPOSE.lock() {
        *p = why;
    }
}

/// Connections on this thread are for `why` until the guard is dropped.
pub fn purpose(why: Why) -> PurposeGuard {
    let old = THREAD_PURPOSE.with(|p| p.replace(Some(why)));
    PurposeGuard(old)
}

pub struct PurposeGuard(Option<Why>);

impl Drop for PurposeGuard {
    fn drop(&mut self) {
        THREAD_PURPOSE.with(|p| p.set(self.0));
    }
}

fn current_purpose() -> Why {
    THREAD_PURPOSE
        .with(Cell::get)
        .unwrap_or_else(|| PURPOSE.lock().map(|p| *p).unwrap_or(Why::Local))
}

/// The gate for a TCP connection, before any name is looked up: with the
/// purpose set by [`set_purpose`] or [`purpose`].
pub fn allow_connect(host: &str, port: u16) -> Result<()> {
    gate().allow(host, port, current_purpose())
}

/// Ask the gate for one trace request by an outbound check (records it).
/// False: infer from versions instead.
pub fn trace_request() -> bool {
    let g = gate();
    g.allow(&g.trace.host, g.trace.port, Why::Outbound).is_ok()
}

/// Every UDP exchange pq-doctor makes (the IKE probe) starts here, and asks
/// the network gate first, like [`allow_connect`] for TCP: before a name is
/// looked up. `localhost` and IP literals are never sent to the resolver.
/// The socket is connected, so only the target's datagrams are read.
pub fn udp_connect(host: &str, port: u16) -> Result<UdpSocket> {
    use std::net::ToSocketAddrs;
    allow_connect(host, port)?;
    let addrs: Vec<SocketAddr> = match literal_addrs(host, port) {
        Some(a) => a,
        None => (host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolving {host}"))?
            .collect(),
    };
    let mut last = None;
    for addr in addrs {
        let local: SocketAddr = if addr.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        match UdpSocket::bind(local).and_then(|s| s.connect(addr).map(|()| s)) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => anyhow::anyhow!(e).context(format!("connecting to {host}:{port}/udp")),
        None => anyhow::anyhow!("{host} resolved to no addresses"),
    })
}

/// The trace URL for this run.
pub fn trace_url() -> String {
    gate().trace.url.clone()
}

/// `localhost`, a loopback or unspecified address, or one of this host's
/// own addresses, written as a literal. Never resolves a name.
pub fn is_local(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    if h.eq_ignore_ascii_case("localhost") || h.eq_ignore_ascii_case("localhost.") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified() || own_address(ip),
        Err(_) => false,
    }
}

/// `localhost`, or a loopback or unspecified address literal: names that
/// say nothing about the network (`--redact` leaves them).
pub fn is_loopback_name(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    h.eq_ignore_ascii_case("localhost")
        || h.eq_ignore_ascii_case("localhost.")
        || h.parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// Is `ip` assigned to this host? Binding a socket to it succeeds only if
/// so; nothing is sent.
fn own_address(ip: IpAddr) -> bool {
    UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// Addresses for a host that needs no lookup: an IP literal, or
/// `localhost` (127.0.0.1 and ::1, without asking the resolver).
pub fn literal_addrs(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let h = host.trim_matches(['[', ']']);
    if h.eq_ignore_ascii_case("localhost") || h.eq_ignore_ascii_case("localhost.") {
        return Some(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ]);
    }
    h.parse::<IpAddr>()
        .ok()
        .map(|ip| vec![SocketAddr::new(ip, port)])
}

/// `--rate`: at most this many new connections per second, spaced evenly.
/// One pacer for the whole run, shared by every probe thread.
pub struct Pacer {
    interval: std::time::Duration,
    next: Mutex<Option<std::time::Instant>>,
}

impl Pacer {
    pub fn new(per_second: f64) -> Pacer {
        Pacer {
            interval: std::time::Duration::from_secs_f64(1.0 / per_second),
            next: Mutex::new(None),
        }
    }

    /// Wait for this connection's slot.
    pub fn wait(&self) {
        let now = std::time::Instant::now();
        let slot = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let slot = match *next {
                Some(n) if n > now => n,
                _ => now,
            };
            *next = Some(slot + self.interval);
            slot
        };
        if slot > now {
            std::thread::sleep(slot - now);
        }
    }
}

static PACER: OnceLock<Pacer> = OnceLock::new();

/// Limit new connections to `per_second` for the rest of the run.
pub fn set_rate(per_second: f64) {
    let _ = PACER.set(Pacer::new(per_second));
}

/// Before a TCP connection: wait for its slot under `--rate`.
pub fn pace() {
    if let Some(p) = PACER.get() {
        p.wait();
    }
}

/// `--rate` values: `10`, `10/s`, `0.5` (one every two seconds).
pub fn parse_rate(s: &str) -> std::result::Result<f64, String> {
    let n = s.trim().strip_suffix("/s").unwrap_or(s.trim());
    match n.parse::<f64>() {
        Ok(v) if v.is_finite() && (0.01..=10_000.0).contains(&v) => Ok(v),
        _ => Err(format!(
            "{s:?}: expected new connections per second, from 0.01 to 10000 (e.g. 10 or 10/s)"
        )),
    }
}

/// Under air-gap, the first of `hosts` that may not be contacted, as an
/// error for the whole command (before any lookup or connection).
pub fn refuse_targets<'a>(hosts: impl IntoIterator<Item = (&'a str, u16)>, why: Why) -> Result<()> {
    let g = gate();
    let Some(src) = &g.airgap else {
        return Ok(());
    };
    let refused: Vec<String> = hosts
        .into_iter()
        .filter(|(h, _)| !is_local(h))
        .map(|(h, p)| endpoint(h, p))
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    let shown: Vec<&str> = refused.iter().take(5).map(String::as_str).collect();
    let more = refused.len().saturating_sub(shown.len());
    bail!(
        "air-gapped by {src}: refusing to contact {}{} ({}). Air-gapped runs connect only to this \
         machine (loopback and its own addresses, as literal IPs or localhost) and look up no names; \
         nothing was contacted",
        shown.join(", "),
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        },
        why.label()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_parsing() {
        assert_eq!(parse_rate("10"), Ok(10.0));
        assert_eq!(parse_rate("2.5/s"), Ok(2.5));
        assert_eq!(parse_rate("0.5"), Ok(0.5));
        for bad in ["0", "-1", "abc", "inf", "NaN", "1e9", "10/m", ""] {
            assert!(parse_rate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pacer_spaces_connections() {
        // 6 connections at 20/s: the first at once, then one every 50 ms.
        let p = Pacer::new(20.0);
        let t = std::time::Instant::now();
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    p.wait();
                    p.wait();
                });
            }
        });
        let took = t.elapsed();
        assert!(took >= std::time::Duration::from_millis(245), "{took:?}");
        assert!(took < std::time::Duration::from_millis(1500), "{took:?}");
        // Idle time isn't banked: after a pause, no burst.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let t = std::time::Instant::now();
        p.wait();
        p.wait();
        p.wait();
        assert!(t.elapsed() >= std::time::Duration::from_millis(95));
    }

    fn gate(airgap: Option<AirGap>, online: bool, trace: &str) -> Gate {
        Gate::new(airgap, online, Trace::parse(trace).unwrap()).unwrap()
    }

    #[test]
    fn config_parses() {
        let c = parse_config(
            "# pq-doctor\nnetwork = \"off\"   # enforced\ntrace_url = 'https://trace.internal/cdn-cgi/trace'\nunknown = 1\n",
        )
        .unwrap();
        assert!(c.network_off);
        assert_eq!(
            c.trace_url.as_deref(),
            Some("https://trace.internal/cdn-cgi/trace")
        );
        assert!(!parse_config("network = on").unwrap().network_off);
        assert!(parse_config("network = off").unwrap().network_off);
        assert!(!parse_config("").unwrap().network_off);
        assert!(parse_config("network = \"of\"").is_err());
        assert!(parse_config("network").is_err());
        // A # inside quotes is not a comment.
        assert_eq!(
            parse_config("trace_url = \"https://h/#x\"")
                .unwrap()
                .trace_url
                .as_deref(),
            Some("https://h/#x")
        );
    }

    #[test]
    fn config_wins_over_env_and_flags() {
        let p = Path::new("/etc/pq-doctor/config.toml");
        let off = Config {
            network_off: true,
            trace_url: None,
        };
        let on = Config::default();
        assert_eq!(
            decide(p, &off, Some("on"), false).unwrap(),
            Some(AirGap::Config(p.into()))
        );
        assert_eq!(
            decide(p, &on, Some("off"), true).unwrap(),
            Some(AirGap::Env)
        );
        assert_eq!(
            decide(p, &on, Some("OFF"), false).unwrap(),
            Some(AirGap::Env)
        );
        assert_eq!(decide(p, &on, None, true).unwrap(), Some(AirGap::Flag));
        assert_eq!(decide(p, &on, Some(""), false).unwrap(), None);
        assert!(decide(p, &on, Some("maybe"), false).is_err());
    }

    #[test]
    fn online_is_refused_when_air_gapped() {
        let e = Gate::new(Some(AirGap::Env), true, Trace::default()).unwrap_err();
        assert!(format!("{e}").contains("PQ_DOCTOR_NETWORK=off"));
        let p = PathBuf::from("/etc/pq-doctor/config.toml");
        let e = Gate::new(Some(AirGap::Config(p)), true, Trace::default()).unwrap_err();
        assert!(format!("{e}").contains("/etc/pq-doctor/config.toml"));
        assert!(Gate::new(None, true, Trace::default()).is_ok());
    }

    #[test]
    fn trace_urls() {
        let t = Trace::parse("https://127.0.0.1:8443/cdn-cgi/trace").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("127.0.0.1", 8443));
        let t = Trace::parse("https://[::1]/cdn-cgi/trace").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 443));
        assert_eq!(t.endpoint(), "[::1]:443");
        let t = Trace::default();
        assert_eq!(
            (t.host.as_str(), t.port),
            ("pq.cloudflareresearch.com", 443)
        );
        assert!(t.is_default());
        assert!(Trace::parse("http://127.0.0.1/cdn-cgi/trace").is_err());
        assert!(Trace::parse("https://u:p@h/").is_err());
        assert!(Trace::parse("https://h:x/").is_err());
        assert!(Trace::parse("https:///x").is_err());
        for bad in [
            "https://h/x'+system('id')+'",
            "https://h/x\"",
            "https://h/a b",
            "https://h/`id`",
            "https://h/\\x",
        ] {
            assert!(Trace::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn local_hosts_need_no_lookup() {
        for h in [
            "127.0.0.1",
            "localhost",
            "LOCALHOST",
            "::1",
            "[::1]",
            "0.0.0.0",
            "127.8.9.10",
        ] {
            assert!(is_local(h), "{h}");
        }
        for h in [
            "example.com",
            "192.0.2.1",
            "2001:db8::1",
            "localhost.example.com",
        ] {
            assert!(!is_local(h), "{h}");
        }
        assert_eq!(literal_addrs("localhost", 1).unwrap().len(), 2);
        assert!(literal_addrs("example.com", 1).is_none());
    }

    #[test]
    fn default_policy() {
        let g = gate(None, false, DEFAULT_TRACE_URL);
        // This machine: always, and not recorded.
        assert!(g.allow("127.0.0.1", 443, Why::Local).is_ok());
        // Local steps can't reach out.
        assert!(g.allow("example.com", 443, Why::Local).is_err());
        // Named targets: yes, recorded.
        assert!(g.allow("example.com", 443, Why::Target("probe")).is_ok());
        // Third parties need --online.
        assert!(g
            .allow("pq.cloudflareresearch.com", 443, Why::Outbound)
            .is_err());
        assert!(g.allow("api.github.com", 443, Why::Gh).is_err());
        assert!(g.allow("ghcr.io", 443, Why::Pull).is_err());
        assert!(!g.outbound_allowed());
        // The push server is a named target: no --online, recorded.
        assert!(g.allow("control.example", 443, Why::Push).is_ok());
        assert!(g.allow("127.0.0.1", 8443, Why::Push).is_ok());
        assert_eq!(
            g.contact_line(),
            "Contacted: example.com:443 (probe), control.example:443 (push)"
        );

        let g = gate(None, true, DEFAULT_TRACE_URL);
        assert!(g.outbound_allowed());
        assert!(g
            .allow("pq.cloudflareresearch.com", 443, Why::Outbound)
            .is_ok());
        assert!(g
            .allow("pq.cloudflareresearch.com", 443, Why::Outbound)
            .is_ok());
        assert_eq!(
            g.contacted(),
            vec![Contact {
                host: "pq.cloudflareresearch.com".into(),
                port: 443,
                why: "outbound checks".into()
            }]
        );
        assert_eq!(
            g.contact_line(),
            "Contacted: pq.cloudflareresearch.com:443 (outbound checks)"
        );

        // A trace server on this machine needs no --online.
        let g = gate(None, false, "https://127.0.0.1:8443/cdn-cgi/trace");
        assert!(g.outbound_allowed());
        // A self-hosted one elsewhere still does.
        let g = gate(None, false, "https://trace.internal/cdn-cgi/trace");
        assert!(!g.outbound_allowed());
    }

    #[test]
    fn air_gapped_policy() {
        let g = gate(Some(AirGap::Flag), false, DEFAULT_TRACE_URL);
        for why in [
            Why::Local,
            Why::Target("probe"),
            Why::Outbound,
            Why::Gh,
            Why::Pull,
            Why::Push,
            Why::Otel,
        ] {
            let e = g.allow("example.com", 443, why).unwrap_err();
            assert!(format!("{e}").contains("air-gapped by --airgapped"), "{e}");
            assert!(g.allow("192.0.2.1", 443, why).is_err());
            assert!(g.allow("127.0.0.1", 443, why).is_ok());
            assert!(g.allow("localhost", 443, why).is_ok());
        }
        assert!(!g.outbound_allowed());
        assert!(g.contacted().is_empty());
        assert_eq!(
            g.contact_line(),
            "Contacted: nothing outside this machine (air-gapped by --airgapped)"
        );
        // A local trace server is fine even air-gapped.
        let g = gate(
            Some(AirGap::Env),
            false,
            "https://localhost:8443/cdn-cgi/trace",
        );
        assert!(g.outbound_allowed());
    }

    #[test]
    fn contact_lines() {
        assert_eq!(contact_line(&[]), "Contacted: nothing outside this machine");
        let c = |h: &str, p, w: &str| Contact {
            host: h.into(),
            port: p,
            why: w.into(),
        };
        assert_eq!(
            contact_line(&[
                c("pq.cloudflareresearch.com", 443, "outbound checks"),
                c("2001:db8::1", 22, "probe")
            ]),
            "Contacted: pq.cloudflareresearch.com:443 (outbound checks), [2001:db8::1]:22 (probe)"
        );
    }

    #[test]
    fn connect_asks_the_gate_before_any_lookup() {
        // Purpose defaults to this machine only: a name is refused, not
        // resolved (the error would say "resolving" otherwise).
        let e = crate::tls::connect(
            "pq-doctor-gate-test.invalid",
            443,
            std::time::Duration::from_secs(1),
        )
        .unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("connects only to this machine"), "{msg}");
        assert!(!msg.contains("resolving"), "{msg}");
    }

    #[test]
    fn purposes_nest_per_thread() {
        assert_eq!(current_purpose(), Why::Local);
        {
            let _g = purpose(Why::Gh);
            assert_eq!(current_purpose(), Why::Gh);
            {
                let _h = purpose(Why::Pull);
                assert_eq!(current_purpose(), Why::Pull);
            }
            assert_eq!(current_purpose(), Why::Gh);
            std::thread::spawn(|| assert_eq!(current_purpose(), Why::Local))
                .join()
                .unwrap();
        }
        assert_eq!(current_purpose(), Why::Local);
    }
}
