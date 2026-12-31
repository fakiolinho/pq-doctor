//! Checks for the machine pq-doctor runs on. Everything here is read-only:
//! version commands, config dumps, and TLS/SSH handshakes to local ports.
//! Nothing leaves this machine unless `--online` is given: then the outbound
//! rows make one request each to Cloudflare's public trace endpoint.

use std::process::Command;
use std::time::Duration;

use crate::report::{Finding, Status};
use crate::ssh;
use crate::tls::{self, is_pq_group, StartTls, TlsProbe};
use crate::version::{self, TlsLib};

pub struct Options {
    /// Where to read config files from (normally `/`).
    pub config_root: std::path::PathBuf,
    pub offline: bool,
    pub timeout: Duration,
    pub ssh_port: u16,
    pub https_port: u16,
}

/// Run a command; stdout and stderr together. `None` if it isn't installed.
fn run(cmd: &str, args: &[&str], offline: bool) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args);
    if offline {
        c.env("PQD_OFFLINE", "1");
    }
    let out = c.output().ok()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    Some(s)
}

/// The interpreter named on a script's `#!` line (`#!/usr/bin/env python3` →
/// `python3`), if it's Python.
pub fn shebang_python(script: &str) -> Option<String> {
    let line = script.lines().next()?.strip_prefix("#!")?.trim();
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let interp = if first.ends_with("/env") {
        parts.find(|p| !p.starts_with('-'))?
    } else {
        first
    };
    interp
        .rsplit('/')
        .next()
        .is_some_and(|n| n.starts_with("python"))
        .then(|| interp.to_string())
}

/// HTTPie (`http`): a real request with HTTPie itself, and the OpenSSL of
/// the Python it runs on.
fn httpie_finding(off: bool) -> Option<Finding> {
    let path = which_bin("http")?;
    let version = run("http", &["--version"], off)?;
    let version = first_line(&version).trim().to_string();
    // Another program called `http` prints something that isn't a version.
    if !version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    let script = std::fs::read(&path).ok()?;
    let python = shebang_python(&String::from_utf8_lossy(&script[..script.len().min(512)]));
    let lib = python.and_then(|py| {
        run(&py, &["-c", "import ssl;print(ssl.OPENSSL_VERSION)"], off)
            .map(|o| first_line(&o).to_string())
    });
    let url = crate::net::trace_url();
    let trace = if crate::net::trace_request() {
        run("http", &["--body", "--timeout", "8", "GET", &url], off)
    } else {
        None
    };
    let mut row = outbound_finding("HTTPie outbound", lib.as_deref(), trace.as_deref());
    row.detail = format!("HTTPie {version}: {}", row.detail);
    Some(row)
}

/// Node-based package managers: `npm`, `yarn` and `pnpm` run on Node.js, so
/// their outbound TLS is the Node.js runtime they use. Run the tool's own
/// version command and measure Node's outbound TLS stack once per tool.
fn package_manager_finding(layer: &str, label: &str, bin: &str, off: bool) -> Option<Finding> {
    let version = run(bin, &["--version"], off)?;
    let version = first_line(&version).trim().to_string();
    if !version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    let node_version = run("node", &["-p", "process.version"], off)
        .map(|o| first_line(&o).trim().to_string())
        .filter(|v| !v.is_empty());
    let out = run(
        "node",
        &["-e", &snippet(NODE_SNIPPET)],
        snippet_offline("node"),
    )?;
    let lib = field(&out, "openssl");
    let trace = out.contains("kex=").then_some(out.as_str());
    let mut row = outbound_finding(layer, lib, trace);
    let runtime = node_version
        .map(|v| format!(" on Node.js {v}"))
        .unwrap_or_default();
    row.detail = format!("{label} {version}{runtime}: {}", row.detail);
    Some(row)
}

/// Bun is its own JavaScript runtime with BoringSSL. BoringSSL does not
/// expose a comparable version number, so offline runs are unknown and
/// `--online` tests the group actually negotiated.
fn bun_finding(off: bool) -> Option<Finding> {
    let version = run("bun", &["--version"], off)?;
    let version = first_line(&version).trim().to_string();
    if !version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    let out = run(
        "bun",
        &["-e", &snippet(BUN_SNIPPET)],
        snippet_offline("bun"),
    )?;
    let lib = field(&out, "boringssl")
        .filter(|v| !v.is_empty())
        .map(|v| format!("BoringSSL {v}"));
    let trace = out.contains("kex=").then_some(out.as_str());
    let mut row = outbound_finding("Bun outbound", lib.as_deref(), trace);
    row.detail = format!("Bun {version}: {}", row.detail);
    Some(row)
}

/// Deno runs its own Rust TLS stack. Its version output does not name the
/// provider, so offline runs are unknown and `--online` tests the group.
fn deno_finding(off: bool) -> Option<Finding> {
    let version = run("deno", &["--version"], off)?;
    let first = first_line(&version);
    let version = first
        .strip_prefix("deno ")
        .unwrap_or(first)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if version.is_empty() {
        return None;
    }
    let out = if snippet_offline("deno") {
        run(
            "deno",
            &["eval", "console.log('deno=' + Deno.version.deno)"],
            true,
        )
    } else {
        run(
            "deno",
            &["eval", "--allow-net", &snippet(DENO_SNIPPET)],
            false,
        )
    }?;
    let trace = out.contains("kex=").then_some(out.as_str());
    let mut row = outbound_finding("Deno outbound", Some("rustls"), trace);
    row.detail = format!("Deno {version}: {}", row.detail);
    Some(row)
}

fn which_bin(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|d| {
            [
                d.join(name),
                d.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)),
            ]
        })
        .find(|p| p.is_file())
}

fn first_line(s: &str) -> &str {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
}

/// `kex=` value from a Cloudflare trace body.
pub fn trace_kex(body: &str) -> Option<String> {
    body.lines()
        .find_map(|l| l.trim().strip_prefix("kex="))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// `key=value` line from snippet output.
fn field<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Classify an outbound client from what it negotiated (if we could test)
/// or from its TLS library version.
pub fn outbound_finding(layer: &str, lib_text: Option<&str>, trace: Option<&str>) -> Finding {
    let lib = lib_text.and_then(version::tls_lib);
    let lib_desc = lib
        .as_ref()
        .map(TlsLib::describe)
        .or_else(|| lib_text.map(str::to_string))
        .unwrap_or_else(|| "unknown TLS library".into());

    if let Some(kex) = trace.and_then(trace_kex) {
        let evidence = crate::report::Evidence {
            protocol: "tls".into(),
            endpoint: Some(crate::net::gate().trace.endpoint()),
            key_exchange: Some(kex.clone()),
            ..Default::default()
        };
        let f = if is_pq_group(&kex) {
            Finding::new(layer, Status::Pq, format!("negotiated {kex} ({lib_desc})"))
        } else {
            Finding::new(
                layer,
                Status::NotPq,
                format!("negotiated {kex}, classical ({lib_desc})"),
            )
        };
        return f.with_evidence(evidence);
    }
    match lib.as_ref().and_then(TlsLib::pq_by_default) {
        Some(true) => Finding::new(
            layer,
            Status::Pq,
            format!("{lib_desc} offers X25519MLKEM768 by default (inferred)"),
        ),
        Some(false) if matches!(lib, Some(TlsLib::LibreSsl(..))) => Finding::new(
            layer,
            Status::NotPq,
            format!("{lib_desc} has no ML-KEM in TLS; needs LibreSSL 4.3+ or OpenSSL 3.5+"),
        ),
        Some(false) => Finding::new(
            layer,
            Status::NotPq,
            format!("{lib_desc} has no ML-KEM; needs OpenSSL 3.5+"),
        ),
        None => Finding::new(
            layer,
            Status::Unknown,
            format!("{lib_desc}: cannot tell from the version alone"),
        ),
    }
}

pub fn tls_finding(layer: &str, r: anyhow::Result<TlsProbe>) -> Finding {
    let p = match r {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("{e:#}");
            // The server answered and said no TLS: that's a verdict, not an unknown.
            if msg.contains("SSL turned off") {
                return Finding::new(
                    layer,
                    Status::NotPq,
                    "SSL turned off: connections are plaintext (fine only if it never leaves the box)",
                );
            }
            return tls_error_finding(layer, &e, &msg);
        }
    };
    // Authentication: the certificate's key says more than the handshake
    // signature scheme, so prefer it.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let auth = if p.quic {
        "certificate hidden in the encrypted handshake".to_string()
    } else {
        match (&p.cert, &p.auth_scheme) {
            (Some(c), _) => {
                let days = c.days_left(now);
                let expiry = if days < 0 {
                    format!(", EXPIRED {}", crate::cert::date(c.not_after_unix))
                } else if days < 30 {
                    format!(", expires in {days} days")
                } else {
                    String::new()
                };
                format!(
                    "cert {} ({}){expiry}",
                    c.key_label(),
                    if c.pq { "PQ" } else { "classical" }
                )
            }
            (None, Some(s)) if p.auth_is_pq() => format!("auth {s} (PQ)"),
            (None, Some(s)) => format!("auth {s} (classical)"),
            (None, None) => "auth unknown".into(),
        }
    };
    let evidence = crate::report::Evidence {
        // QUIC runs TLS 1.3 inside QUIC packets; CycloneDX has no QUIC
        // protocol type, so its evidence is kept under tls (as pcap does).
        protocol: "tls".into(),
        endpoint: Some(p.endpoint.clone()),
        version: p
            .protocol
            .as_deref()
            .map(|v| v.replace("TLSv1_", "1.").replace("TLSv", "")),
        key_exchange: p.default_group.clone(),
        pq_key_exchange: p.pq_only.as_ref().ok().cloned(),
        mlkem1024_key_exchange: p.mlkem1024.clone().and_then(Result::ok),
        mlkem1024_refused: p.mlkem1024.clone().and_then(Result::err),
        mlkem1024_preferred: p.mlkem1024_preferred.clone(),
        mlkem768_key_exchange: p.mlkem768.clone().and_then(Result::ok),
        mlkem768_refused: p.mlkem768.clone().and_then(Result::err),
        tls12_key_exchange: p.tls12.clone().and_then(Result::ok),
        tls12_refused: p.tls12.clone().and_then(Result::err),
        group_probes: p.group_probes.clone(),
        signature: p.auth_scheme.clone(),
        cert: p.cert.clone(),
        ..Default::default()
    }
    .with_chain(p.chain.clone())
    .with_client_auth((!p.quic).then_some(p.client_auth_schemes.as_deref()));
    // MySQL/MariaDB announce their version before TLS starts.
    let auth = match &p.server {
        Some(v) => format!("{auth}; server {v}"),
        None => auth,
    };
    let auth = match p.chain.note() {
        Some(note) => format!("{auth}; {note}"),
        None => auth,
    };
    let auth = match p.client_auth_note() {
        Some(note) => format!("{auth}; {note}"),
        None => auth,
    };
    let default = p.default_group.clone().unwrap_or_else(|| "?".into());
    let proto = if p.quic {
        "QUIC (TLS 1.3)".to_string()
    } else {
        p.protocol
            .as_deref()
            .map(|v| v.replace("TLSv1_", "TLS 1.").replace("TLSv", ""))
            .unwrap_or_else(|| "TLS".into())
    };
    let f = match &p.pq_only {
        Ok(group) => {
            if p.default_group.as_deref().is_some_and(|g| !is_pq_group(g)) {
                Finding::new(
                    layer,
                    Status::Partial,
                    format!("accepts {group} but chose {default} when offered both; {auth}"),
                )
            } else {
                Finding::new(
                    layer,
                    Status::Pq,
                    format!("{proto}, negotiates {group}; {auth}"),
                )
            }
        }
        Err(outcome) => {
            let closed_or_reset = matches!(
                outcome,
                crate::tls::HandshakeOutcome::ClosedBeforeReply
                    | crate::tls::HandshakeOutcome::ResetBeforeReply
                    | crate::tls::HandshakeOutcome::ClosedAfterBytes(_)
                    | crate::tls::HandshakeOutcome::ResetAfterBytes(_)
            );
            let why = outcome.message(13);
            if closed_or_reset && p.default_group.is_none() {
                // A close or reset with no successful classical handshake
                // only says the probe got no verdict.
                Finding::new(
                    layer,
                    Status::Unknown,
                    format!(
                        "{proto}, PQ-only hello: {why}; no classical handshake completed; {auth}"
                    ),
                )
            } else if p.default_group.is_some() && closed_or_reset {
                // Differential evidence: the classical hello completed and
                // the PQ-only hello was closed or reset.
                Finding::new(
                    layer,
                    Status::NotPq,
                    format!(
                        "{proto}, classical only: {default}; classical hello completes ({default}); PQ-only hello: {why}; {auth}"
                    ),
                )
            } else if p.default_group.is_some() && matches!(p.mlkem1024, Some(Ok(_))) {
                // `--profile cnsa2`: PQ only for clients that offer
                // ML-KEM-1024 (an AWS CNSA2 policy, for one).
                Finding::new(
                    layer,
                    Status::NotPq,
                    format!("{proto}, takes ML-KEM-1024 but chose {default} when offered both; {default} for clients without it; {auth}"),
                )
            } else if p.default_group.is_none() && matches!(p.mlkem1024, Some(Ok(_))) {
                // Only the `--profile cnsa2` handshake got through.
                Finding::new(
                    layer,
                    Status::NotPq,
                    format!("{proto}, takes only ML-KEM-1024; X25519MLKEM768, X25519, secp256r1 and secp384r1 did not complete; {auth}"),
                )
            } else if p.default_group.is_some() {
                Finding::new(
                    layer,
                    Status::NotPq,
                    format!("{proto}, classical only: {default}; PQ-only hello: {why}; {auth}"),
                )
            } else {
                Finding::new(
                    layer,
                    Status::Unknown,
                    format!(
                        "{proto}, PQ-only hello: {why}; no classical handshake completed; {auth}"
                    ),
                )
            }
        }
    };
    let mut f = f.with_evidence(evidence);
    crate::vpn::appliance_hint_with_headers(&mut f, &p.headers);
    f
}

/// Turn a failed TLS probe error into an unknown row with the captured
/// outcome, a simplified terminal detail and the gate reason.
fn tls_error_finding(layer: &str, e: &anyhow::Error, msg: &str) -> Finding {
    let mut f = Finding::new(layer, Status::Unknown, msg.to_string());
    if let Some(hf) = crate::tls::handshake_failure(e) {
        f.row_detail = Some(msg.to_string());
        f.failure_reason = Some(hf.outcome.reason_code().to_string());
        let text = match &hf.outcome {
            crate::tls::HandshakeOutcome::TimedOut(secs) => {
                format!("timed out after {secs} s")
            }
            crate::tls::HandshakeOutcome::NotTls(_) => "not a TLS service".to_string(),
            other => other.message(hf.tls_version),
        };
        f.failure_text = Some(text);
        return f;
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("resolving")
        || lower.contains("failed to lookup")
        || lower.contains("nodename nor servname")
    {
        let host = resolving_host(msg)
            .or_else(|| host_from_layer(layer))
            .unwrap_or_else(|| "the host".into());
        f.row_detail = Some(format!("DNS lookup failed for {host}"));
        f.failure_reason = Some("dns".into());
        f.failure_text = Some("DNS lookup failed".into());
        return f;
    }
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("no connection could be made")
    {
        let endpoint = connecting_target(msg)
            .or_else(|| host_from_layer(layer))
            .unwrap_or_else(|| "the target".into());
        f.row_detail = Some(format!("connection refused on {endpoint}"));
        f.failure_reason = Some("refused".into());
        f.failure_text = Some("connection refused".into());
        return f;
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("wouldblock") {
        f.row_detail = Some(crate::tls::HandshakeOutcome::Other(msg.to_string()).message(13));
        f.failure_reason = Some("timeout".into());
        f.failure_text = Some("timed out".into());
        return f;
    }
    if lower.contains("closed") || lower.contains("unexpected end of file") {
        f.row_detail = Some(msg.to_string());
        f.failure_reason = Some("closed".into());
        f.failure_text = Some("connection closed before any TLS reply".into());
        return f;
    }
    if lower.contains("reset") {
        f.row_detail = Some(msg.to_string());
        f.failure_reason = Some("reset".into());
        f.failure_text = Some("connection reset before any TLS reply".into());
        return f;
    }
    f.row_detail = Some(crate::tls::HandshakeOutcome::Other(msg.to_string()).message(13));
    f.failure_reason = Some("other".into());
    f.failure_text = Some(f.row_detail.clone().unwrap_or_else(|| msg.to_string()));
    f
}

fn resolving_host(msg: &str) -> Option<String> {
    let idx = msg.find("resolving ")?;
    let rest = &msg[idx + "resolving ".len()..];
    let end = rest.find(": ").unwrap_or(rest.len());
    let host = rest[..end].trim();
    (!host.is_empty()).then(|| host.to_string())
}

fn connecting_target(msg: &str) -> Option<String> {
    let idx = msg.find("connecting to ")?;
    let rest = &msg[idx + "connecting to ".len()..];
    let end = rest.find(": ").unwrap_or(rest.len());
    let target = rest[..end].trim();
    (!target.is_empty()).then(|| target.to_string())
}

fn host_from_layer(layer: &str) -> Option<String> {
    let rest = layer.split_once(' ').map(|(_, r)| r).unwrap_or(layer);
    let host = rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest);
    (!host.is_empty()).then(|| host.to_string())
}

/// A service where TLS is optional: a handshake gives the usual verdict; a
/// port that doesn't answer TLS at all is plaintext.
pub fn maybe_tls_finding(layer: &str, name: &str, r: anyhow::Result<TlsProbe>) -> Finding {
    let e = match r {
        Ok(p) => return tls_finding(layer, Ok(p)),
        Err(e) => e,
    };
    let msg = format!("{e:#}");
    if let Some(hf) = crate::tls::handshake_failure(&e) {
        let unknown = matches!(
            hf.outcome,
            crate::tls::HandshakeOutcome::ClosedBeforeReply
                | crate::tls::HandshakeOutcome::ResetBeforeReply
                | crate::tls::HandshakeOutcome::ClosedAfterBytes(_)
                | crate::tls::HandshakeOutcome::ResetAfterBytes(_)
                | crate::tls::HandshakeOutcome::TimedOut(_)
                | crate::tls::HandshakeOutcome::Alert(_)
                | crate::tls::HandshakeOutcome::WrongVersion
        );
        if unknown {
            let mut f = tls_error_finding(layer, &e, &msg);
            if matches!(
                hf.outcome,
                crate::tls::HandshakeOutcome::Alert(_) | crate::tls::HandshakeOutcome::WrongVersion
            ) {
                f.detail = format!("speaks TLS, but the handshake failed: {msg}");
                f.row_detail = Some(f.detail.clone());
            }
            return f;
        }
    }
    if msg.contains("connecting to") || msg.contains("resolving") {
        return tls_error_finding(layer, &e, &msg);
    }
    // A TLS alert means the port speaks TLS: the handshake failed for some
    // other reason (client certificate required, no common cipher, ...).
    if msg.contains("handshake_failure") || msg.contains("fatal alert") || msg.contains("TLS 1.3") {
        return Finding::new(
            layer,
            Status::Unknown,
            format!("speaks TLS, but the handshake failed: {msg}"),
        );
    }
    let detail = match name {
        "oracle" => "no TLS handshake on this port: plain Oracle Net (native network encryption, if on, is classical Diffie-Hellman, not TLS, and isn't checked)".to_string(),
        _ => format!("no TLS handshake on this port (plaintext {name}?)"),
    };
    Finding::new(layer, Status::NotPq, detail)
}

pub fn ssh_finding(layer: &str, r: anyhow::Result<ssh::SshProbe>) -> Finding {
    match r {
        Err(e) => Finding::new(layer, Status::Unknown, format!("{e:#}")),
        Ok(p) => {
            let evidence = crate::report::Evidence {
                protocol: "ssh".into(),
                endpoint: Some(p.endpoint.clone()),
                version: Some("2.0".into()),
                key_exchange: p.pq_kex().first().map(|s| s.to_string()),
                ssh_kex: p.kex.clone(),
                ssh_host_keys: p.host_keys.clone(),
                ..Default::default()
            };
            // "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4" -> "OpenSSH_10.0p2"
            let server = p
                .banner
                .trim_start_matches("SSH-2.0-")
                .split_whitespace()
                .next()
                .unwrap_or("SSH server")
                .to_string();
            let pq = p.pq_kex();
            let f = if pq.is_empty() {
                let offered = p.kex.iter().take(2).cloned().collect::<Vec<_>>().join(", ");
                Finding::new(
                    layer,
                    Status::NotPq,
                    format!("{server}: only classical key exchange ({offered}, ...)"),
                )
            } else {
                let more = match pq.len() {
                    1 => String::new(),
                    n => format!(" (+{} more PQ)", n - 1),
                };
                Finding::new(
                    layer,
                    Status::Pq,
                    format!(
                        "{server}: offers {}{more}; host key {} (classical)",
                        pq[0],
                        p.host_keys.first().map(String::as_str).unwrap_or("?")
                    ),
                )
            };
            f.with_evidence(evidence)
        }
    }
}

/// OpenSSH client version from `ssh -V`, e.g. "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13".
pub fn ssh_client_finding(out: &str) -> Finding {
    let layer = "SSH client (outbound)";
    // "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026" -> "OpenSSH_10.0p2"
    let short = first_line(out)
        .split([',', ' '])
        .next()
        .unwrap_or("")
        .to_string();
    match version::triple_after(out, "OpenSSH_") {
        Some((maj, min, _)) if (maj, min) >= (9, 9) => Finding::new(
            layer,
            Status::Pq,
            format!("{}: offers mlkem768x25519-sha256 by default", short),
        ),
        Some((maj, _, _)) if maj >= 9 => Finding::new(
            layer,
            Status::Pq,
            format!(
                "{}: offers sntrup761x25519 by default (ML-KEM needs 9.9+)",
                short
            ),
        ),
        Some((maj, min, _)) if (maj, min) >= (8, 9) => Finding::new(
            layer,
            Status::NotPq,
            format!(
                "{}: has sntrup761x25519 but prefers ECDH, so it is not used by default. Upgrade to 9.0+ or put sntrup761x25519-sha512 first in KexAlgorithms",
                short
            ),
        ),
        Some(_) => Finding::new(
            layer,
            Status::NotPq,
            format!("{}: no PQ key exchange in this version", short),
        ),
        None => Finding::new(layer, Status::Unknown, short.to_string()),
    }
}

/// Does this `openssl` binary know the X25519MLKEM768 group? Asks it to set
/// the group for a connection to a closed local port: a library that doesn't
/// know the group refuses before connecting. No network, no handshake.
pub fn openssl_knows_mlkem(bin: &str) -> Option<bool> {
    let out = std::process::Command::new(bin)
        .args([
            "s_client",
            "-groups",
            "X25519MLKEM768",
            "-connect",
            "127.0.0.1:9",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    classify_group_test(&text)
}

/// Read the output of `openssl s_client -groups X25519MLKEM768 ...`.
pub fn classify_group_test(text: &str) -> Option<bool> {
    let t = text.to_ascii_lowercase();
    if t.contains("failed to set groups")
        || t.contains("ssl_conf_cmd(-groups")
        || t.contains("unknown group")
        || t.contains("error setting groups")
        || t.contains("unknown option")
    {
        Some(false)
    } else if t.contains("connect") || t.contains("refused") || t.contains("errno") {
        // It got as far as connecting, so the group was accepted.
        Some(true)
    } else {
        None
    }
}

/// The RHEL-family system crypto policy (Rocky, Alma, CentOS, RHEL, Oracle,
/// Fedora): its name and whether its OpenSSL group list includes ML-KEM.
/// `None` where there are no crypto policies.
pub fn crypto_policy(root: &std::path::Path) -> Option<(String, bool)> {
    let name = std::fs::read_to_string(root.join("etc/crypto-policies/state/current"))
        .or_else(|_| std::fs::read_to_string(root.join("etc/crypto-policies/config")))
        .ok()?
        .trim()
        .to_string();
    let backend =
        std::fs::read_to_string(root.join("etc/crypto-policies/back-ends/opensslcnf.config"))
            .ok()?;
    let groups = backend
        .lines()
        .find(|l| l.trim_start().to_ascii_lowercase().starts_with("groups"))?;
    Some((name, groups.to_ascii_uppercase().contains("MLKEM")))
}

pub fn crypto_policy_finding(name: &str, has_mlkem: bool) -> Finding {
    if has_mlkem {
        Finding::new(
            "System crypto policy",
            Status::Pq,
            format!("{name}: OpenSSL group list includes ML-KEM hybrids"),
        )
    } else {
        Finding::new(
            "System crypto policy",
            Status::NotPq,
            format!("{name}: OpenSSL group list has no ML-KEM, so every program using the system policy stays classical"),
        )
    }
    .with_check("crypto-policy")
}

/// A row for an `openssl` binary: tested when possible, inferred otherwise.
fn openssl_finding(layer: &str, bin: &str, policy: Option<&(String, bool)>) -> Option<Finding> {
    let out = Command::new(bin).arg("version").output().ok()?;
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let lib = version::tls_lib(&line);
    let desc = lib
        .as_ref()
        .map(TlsLib::describe)
        .unwrap_or_else(|| line.clone());
    let where_ = if bin.contains('/') {
        format!(" at {bin}")
    } else {
        String::new()
    };
    let by_default = lib.as_ref().and_then(TlsLib::pq_by_default);
    let config = crate::openssl::Config::system(bin);
    if let (Some((name, false)), Some(true)) = (policy, openssl_knows_mlkem(bin)) {
        return Some(
            Finding::new(
                layer,
                Status::NotPq,
                format!("{desc}{where_} supports X25519MLKEM768, but the crypto policy {name} doesn't offer it"),
            )
            .with_check("crypto-policy"),
        );
    }
    let f = match (openssl_knows_mlkem(bin), by_default) {
        (Some(false), _) => Finding::new(
            layer,
            Status::NotPq,
            format!("{desc}{where_}: doesn't support X25519MLKEM768 (tested)"),
        ),
        (Some(true), Some(true)) => Finding::new(
            layer,
            Status::Pq,
            format!("{desc}{where_}: supports and offers X25519MLKEM768 by default (tested)"),
        ),
        (Some(true), _) => Finding::new(
            layer,
            Status::Partial,
            format!("{desc}{where_}: supports X25519MLKEM768, but doesn't offer it by default"),
        ),
        (None, _) => outbound_finding(layer, Some(&line), None),
    };
    Some(crate::openssl::apply(f, &config))
}

/// `ssl_ecdh_curve` values from `nginx -T`, ignoring comments.
pub fn nginx_curves(config_dump: &str) -> Vec<String> {
    // Directives can share a line (`server { ...; ssl_ecdh_curve X; }`), so
    // split statements on ; { } after dropping comments.
    config_dump
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split([';', '{', '}']))
        .map(str::trim)
        .filter_map(|stmt| stmt.strip_prefix("ssl_ecdh_curve"))
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map(|rest| rest.trim().to_string())
        .collect()
}

#[cfg(test)]
pub fn nginx_finding(v_out: &str, t_out: Option<&str>) -> Finding {
    nginx_finding_with_policy(v_out, t_out, None)
}

pub fn nginx_finding_with_policy(
    v_out: &str,
    t_out: Option<&str>,
    policy: Option<&(String, bool)>,
) -> Finding {
    let layer = "nginx config";
    // Prefer the library nginx is running with over the one it was built with.
    let lib_line = v_out
        .lines()
        .find(|l| l.contains("running with"))
        .or_else(|| v_out.lines().find(|l| l.contains("built with")))
        .unwrap_or("");
    let lib = version::tls_lib(lib_line);
    let lib_desc = lib
        .as_ref()
        .map(TlsLib::describe)
        .unwrap_or_else(|| "unknown TLS library".into());

    let config_readable = t_out.is_some_and(|t| t.contains("configuration file"));
    let curves = t_out.map(nginx_curves).unwrap_or_default();
    let pinned_classical: Vec<&String> = curves
        .iter()
        .filter(|c| !c.eq_ignore_ascii_case("auto") && !is_pq_group(c))
        .collect();

    if !pinned_classical.is_empty() {
        return Finding::new(
            layer,
            Status::NotPq,
            format!(
                "ssl_ecdh_curve pins classical groups ({}); add X25519MLKEM768",
                pinned_classical
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" | ")
            ),
        );
    }
    let cfg_note = if config_readable {
        if curves.is_empty() {
            "no ssl_ecdh_curve override"
        } else {
            "ssl_ecdh_curve includes a PQ group"
        }
    } else {
        "config not readable as this user (ssl_ecdh_curve not checked; `sudo pq-doctor scan` reads it and may show more)"
    };
    if let (Some((name, false)), true) = (policy, curves.is_empty()) {
        return Finding::new(
            layer,
            Status::NotPq,
            format!("{lib_desc}; the crypto policy {name} removes ML-KEM and nginx sets no groups of its own"),
        )
        .with_check("crypto-policy");
    }
    match lib.as_ref().and_then(TlsLib::pq_by_default) {
        Some(true) => Finding::new(layer, Status::Pq, format!("{lib_desc}; {cfg_note}")),
        Some(false) => Finding::new(
            layer,
            Status::NotPq,
            format!("{lib_desc} has no ML-KEM; {cfg_note}"),
        ),
        None => Finding::new(layer, Status::Unknown, format!("{lib_desc}; {cfg_note}")),
    }
}

fn year_of(s: &str) -> Option<u32> {
    s.split(|c: char| !c.is_ascii_digit())
        .find(|t| t.len() == 4 && t.starts_with("20"))
        .and_then(|t| t.parse().ok())
}

pub fn cloudflared_finding(out: &str) -> Finding {
    let layer = "cloudflared tunnel";
    let first = first_line(out);
    let line = first.split(" (built").next().unwrap_or(first);
    match year_of(line) {
        Some(y) if y >= 2024 => Finding::new(
            layer,
            Status::Pq,
            format!("{line}: PQ key agreement to Cloudflare by default; auth classical"),
        ),
        Some(_) => Finding::new(
            layer,
            Status::Partial,
            format!("{line}: old release, PQ only with --post-quantum; update"),
        ),
        None => Finding::new(layer, Status::Unknown, line.to_string()),
    }
}

const PHP_SNIPPET: &str = r#"
$v = function_exists('curl_version') ? curl_version()['ssl_version'] : '';
echo "ssl=$v\n";
echo "openssl=" . (defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : '') . "\n";
if (!getenv('PQD_OFFLINE') && function_exists('curl_init')) {
  $c = curl_init('__URL__');
  curl_setopt($c, CURLOPT_RETURNTRANSFER, true);
  curl_setopt($c, CURLOPT_TIMEOUT, 8);
  $b = curl_exec($c);
  if ($b !== false) echo $b;
}
"#;

const NODE_SNIPPET: &str = r#"
console.log('openssl=OpenSSL ' + process.versions.openssl);
if (!process.env.PQD_OFFLINE) {
  require('https').get('__URL__', { timeout: 8000 }, r => {
    let d = ''; r.on('data', c => d += c); r.on('end', () => console.log(d));
  }).on('error', e => console.log('error=' + e.message));
}
"#;

const BUN_SNIPPET: &str = r#"
const v = process.versions;
console.log('boringssl=' + (v.boringssl || ''));
if (!process.env.PQD_OFFLINE) {
  try {
    const r = await fetch('__URL__');
    console.log(await r.text());
  } catch (e) {
    console.log('error=' + e.message);
  }
}
"#;

const DENO_SNIPPET: &str = r#"
console.log('deno=' + Deno.version.deno);
try {
  const r = await fetch('__URL__');
  console.log(await r.text());
} catch (e) {
  console.log('error=' + e.message);
}
"#;

const PY_SNIPPET: &str = r#"
import os, ssl, urllib.request
print('openssl=' + ssl.OPENSSL_VERSION)
if not os.environ.get('PQD_OFFLINE'):
    try:
        print(urllib.request.urlopen('__URL__', timeout=8).read().decode())
    except Exception as e:
        print('error=' + str(e))
"#;

const RUBY_SNIPPET: &str = r#"
require "openssl"
require "net/http"
puts "openssl=#{OpenSSL::OPENSSL_LIBRARY_VERSION}"
unless ENV["PQD_OFFLINE"]
  begin
    puts Net::HTTP.get(URI("__URL__"))
  rescue => e
    puts "error=#{e}"
  end
end
"#;

fn snippet(s: &str) -> String {
    s.replace("__URL__", &crate::net::trace_url())
}

/// Should a runtime's snippet make its trace request? Asks the network gate
/// (which records the contact) only when the runtime is installed.
fn snippet_offline(cmd: &str) -> bool {
    which_bin(cmd).is_none() || !crate::net::trace_request()
}

/// RDP on this box.
pub const RDP_PORT: u16 = 3389;
/// PostgreSQL and MySQL/MariaDB on this box.
pub const POSTGRES_PORT: u16 = 5432;
pub const MYSQL_PORT: u16 = 3306;
/// Redis: TLS port first, then the plain one.
pub const REDIS_PORTS: [u16; 2] = [6380, 6379];
/// SMTP and submission (STARTTLS).
pub const SMTP_PORTS: [u16; 2] = [25, 587];

/// Every local TCP port `scan` connects to (on 127.0.0.1) when it's open,
/// with what it expects there. `--plan` prints this list.
pub fn local_ports(https_port: u16, ssh_port: u16) -> Vec<(u16, String)> {
    let mut v = vec![
        (https_port, "HTTPS".to_string()),
        (ssh_port, "SSH".to_string()),
        (RDP_PORT, "RDP".to_string()),
        (POSTGRES_PORT, "PostgreSQL".to_string()),
        (MYSQL_PORT, "MySQL/MariaDB".to_string()),
    ];
    v.extend(REDIS_PORTS.iter().map(|p| (*p, "Redis".to_string())));
    v.extend(SMTP_PORTS.iter().map(|p| (*p, "SMTP STARTTLS".to_string())));
    v.extend(LOCAL_SERVICES.iter().map(|(p, n, _)| (*p, n.to_string())));
    v
}

/// The clients whose outbound rows make a real request with `--online`, one
/// each, to the trace URL. Without `--online` (or a trace URL on this
/// machine) they are inferred from versions.
pub const OUTBOUND_CLIENTS: &[&str] = &[
    "curl",
    "HTTPie (http)",
    "PHP (curl extension)",
    "Node.js",
    "npm",
    "Yarn",
    "pnpm",
    "Bun",
    "Deno",
    "Python",
    "Ruby",
    "Homebrew's curl and Ruby",
    "the curl matching git's libcurl",
    "wget",
    "the curl nvm uses",
    "PowerShell (Windows)",
];

/// Local services the host audit probes when their port is open.
const LOCAL_SERVICES: &[(u16, &str, crate::target::Kind)] = {
    use crate::target::Kind::{MaybeTls, Service, Tls};
    &[
        (1433, "SQL Server", Tls(StartTls::Mssql)),
        (389, "LDAP", Tls(StartTls::Ldap)),
        (636, "LDAPS", Tls(StartTls::None)),
        (2484, "Oracle TCPS", MaybeTls("oracle")),
        (
            26257,
            "CockroachDB",
            Service("cockroachdb", StartTls::Postgres),
        ),
        (9093, "Kafka SSL", MaybeTls("kafka")),
        (5671, "RabbitMQ AMQPS", MaybeTls("rabbitmq")),
        (4222, "NATS", Tls(StartTls::Nats)),
        (2379, "etcd", MaybeTls("etcd")),
        (8200, "Vault", MaybeTls("vault")),
    ]
};

/// The box's main services: their verdict stands even when they listen on
/// loopback only (a database or web server is what the machine is for, and
/// loopback today is one config line from the network tomorrow).
fn main_service(check: &str) -> bool {
    matches!(
        check,
        "https-local"
            | "ssh-server"
            | "rdp"
            | "postgres"
            | "mysql"
            | "mssql"
            | "maybe-tls:oracle"
            | "cockroachdb"
            | "redis"
            | "smtp"
    )
}

/// The local-only rule for rows that probed a local port. A port nothing
/// listens on beyond loopback can't carry traffic off this machine: other
/// services there become `info` ("local only"), with what was seen kept in
/// the detail. Main services keep their verdict, with a note. Ports whose
/// reach is unknown (another user's process, without root) are left alone.
pub fn apply_reach(f: &mut [Finding], probed: &[(usize, u16)], reach: &crate::services::Reach) {
    for &(i, port) in probed {
        let Some(row) = f.get_mut(i) else { continue };
        if reach.get(&port) != Some(&false) || row.status == Status::Info {
            continue;
        }
        if main_service(&row.check) {
            row.detail.push_str(
                "; listens on loopback only, so nothing off this machine reaches it today (verdict kept: a main service)",
            );
        } else {
            row.detail = format!(
                "{}, not a verdict: {} (seen: {})",
                crate::services::LOCAL_ONLY,
                row.detail,
                row.status.word()
            );
            row.status = Status::Info;
            row.fix = None;
        }
    }
}

/// Rows from one part of the audit, and the local ports they probed (index
/// into `rows`), for the local-only rule.
/// Is a process listening on this local UDP port? Used for the QUIC probe
/// on UDP/443; TCP checks can't see it. Local reads only.
fn udp_port_listening(port: u16) -> bool {
    #[cfg(target_os = "linux")]
    {
        let want = format!(":{port:04X}");
        for f in ["/proc/net/udp", "/proc/net/udp6"] {
            if let Ok(text) = std::fs::read_to_string(f) {
                for line in text.lines().skip(1) {
                    if let Some(local) = line.split_whitespace().nth(1) {
                        if local.to_ascii_uppercase().ends_with(&want) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("lsof")
            .args(["-nP", &format!("-iUDP:{port}"), "-F"])
            .output()
            .is_ok_and(|o| !o.stdout.is_empty())
    }
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "$p = Get-NetUDPEndpoint -LocalPort {port} -ErrorAction SilentlyContinue; if ($p) {{ 'yes' }}"
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .is_ok_and(|o| !o.stdout.is_empty())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = port;
        false
    }
}

#[derive(Default)]
struct Part {
    rows: Vec<Finding>,
    probed: Vec<(usize, u16)>,
}

impl Part {
    fn push(&mut self, f: Finding) {
        self.rows.push(f);
    }
    fn probe(&mut self, port: u16, f: Finding) {
        self.probed.push((self.rows.len(), port));
        self.rows.push(f);
    }
    fn of(rows: Vec<Finding>) -> Part {
        Part {
            rows,
            probed: vec![],
        }
    }
}

pub fn audit(opts: &Options) -> Vec<Finding> {
    let off = opts.offline;
    let t = opts.timeout;

    // Shared, cheap inputs first.
    crate::progress::step("Testing the system TLS library");
    let policy = crypto_policy(&opts.config_root);
    let system_lib = run("openssl", &["version"], off).map(|o| first_line(&o).to_string());
    let brew_lib = [
        "/opt/homebrew/opt/openssl/bin/openssl",
        "/usr/local/opt/openssl/bin/openssl",
    ]
    .iter()
    .find(|b| std::path::Path::new(b).exists())
    .and_then(|b| run(b, &["version"], off))
    .map(|o| first_line(&o).to_string());
    let policy = policy.as_ref();
    let system_lib = system_lib.as_deref();
    let brew_lib = brew_lib.as_deref();

    // Every part is independent: run them together, then put the rows back
    // in this order, so the output doesn't depend on which finished first.
    type Job<'a> = Box<dyn FnOnce() -> Part + Send + 'a>;
    // One job per local port, so a silent port costs one timeout, not a
    // timeout for every port after it.
    let tls_port = |port: u16, label: String, mode: StartTls| -> Job {
        Box::new(move || {
            let mut p = Part::default();
            if tls::port_open("127.0.0.1", port) {
                p.probe(
                    port,
                    tls_finding(
                        &label,
                        tls::probe("127.0.0.1", port, Some("localhost"), mode, t),
                    ),
                );
            }
            p
        })
    };
    let mut jobs: Vec<Job> = vec![
        // System TLS library, and a Homebrew OpenSSL if there is one (macOS's
        // own `openssl` is LibreSSL; Homebrew tools use their own OpenSSL).
        Box::new(move || {
            let mut p = Part::default();
            if let Some((name, has)) = policy {
                p.push(crypto_policy_finding(name, *has));
            }
            if let Some(row) = openssl_finding("System OpenSSL", "openssl", policy) {
                p.push(row);
            }
            for brew in [
                "/opt/homebrew/opt/openssl/bin/openssl",
                "/usr/local/opt/openssl/bin/openssl",
                "/home/linuxbrew/.linuxbrew/opt/openssl/bin/openssl",
            ] {
                if std::path::Path::new(brew).exists() {
                    if let Some(row) = openssl_finding("Homebrew OpenSSL", brew, None) {
                        p.push(row);
                    }
                    break;
                }
            }
            p
        }),
        // Inbound HTTPS on this box.
        {
            crate::progress::step("Checking HTTPS, nginx and Apache");
            tls_port(
                opts.https_port,
                format!("HTTPS on this box (:{})", opts.https_port),
                StartTls::None,
            )
        },
        Box::new(move || {
            let mut p = Part::default();
            if let Some(v) = run("nginx", &["-V"], off) {
                let t_out = run("nginx", &["-T"], off);
                if !t_out
                    .as_deref()
                    .is_some_and(|t| t.contains("configuration file"))
                {
                    crate::privs::limited(crate::privs::Need::Config, "nginx config (nginx -T)");
                }
                p.push(nginx_finding_with_policy(&v, t_out.as_deref(), policy));
            }
            p
        }),
        // Apache: mod_ssl links the system OpenSSL (Homebrew's httpd, Homebrew's).
        Box::new(move || {
            let apache_installed = ["apachectl", "apache2ctl", "apache2", "httpd"]
                .iter()
                .any(|b| run(b, &["-v"], off).is_some_and(|o| o.contains("Apache")));
            Part::of(
                crate::apache::audit(
                    &opts.config_root,
                    apache_installed,
                    system_lib,
                    brew_lib,
                    policy,
                )
                .into_iter()
                .collect(),
            )
        }),
        // SSH.
        Box::new(move || {
            crate::progress::step("Checking SSH");
            let mut p = Part::default();
            if tls::port_open("127.0.0.1", opts.ssh_port) {
                p.probe(
                    opts.ssh_port,
                    ssh_finding(
                        &format!("SSH server (:{})", opts.ssh_port),
                        ssh::probe("127.0.0.1", opts.ssh_port, t),
                    ),
                );
            }
            if let Some(out) = run("ssh", &["-V"], off) {
                p.push(ssh_client_finding(&out));
            }
            p
        }),
        // Outbound clients.
        Box::new(move || {
            crate::progress::step("Checking outbound HTTPS from curl");
            let mut p = Part::default();
            if let Some(v) = run("curl", &["-V"], off) {
                let trace = if crate::net::trace_request() {
                    run(
                        "curl",
                        &["-s", "--max-time", "8", &crate::net::trace_url()],
                        off,
                    )
                } else {
                    None
                };
                p.push(outbound_finding(
                    "curl outbound",
                    Some(first_line(&v)),
                    trace.as_deref(),
                ));
            }
            p
        }),
        Box::new(move || Part::of(httpie_finding(off).into_iter().collect())),
        Box::new(move || {
            crate::progress::step("Checking outbound HTTPS from PHP");
            let mut p = Part::default();
            if let Some(out) = run(
                "php",
                &["-r", &snippet(PHP_SNIPPET)],
                snippet_offline("php"),
            ) {
                if out.contains("openssl=") {
                    let lib = field(&out, "ssl").or_else(|| field(&out, "openssl"));
                    p.push(outbound_finding("PHP outbound (curl ext)", lib, Some(&out)));
                }
            }
            p
        }),
        Box::new(move || {
            crate::progress::step("Checking outbound HTTPS from Node.js");
            let mut p = Part::default();
            if let Some(out) = run(
                "node",
                &["-e", &snippet(NODE_SNIPPET)],
                snippet_offline("node"),
            ) {
                if out.contains("openssl=") {
                    p.push(outbound_finding(
                        "Node.js outbound",
                        field(&out, "openssl"),
                        Some(&out),
                    ));
                }
            }
            p
        }),
        Box::new(move || {
            crate::progress::step(
                "Checking outbound HTTPS from JavaScript runtimes and package managers",
            );
            Part::of(
                [
                    package_manager_finding("npm outbound", "npm", "npm", off),
                    package_manager_finding("Yarn outbound", "Yarn", "yarn", off),
                    package_manager_finding("pnpm outbound", "pnpm", "pnpm", off),
                    bun_finding(off),
                    deno_finding(off),
                ]
                .into_iter()
                .flatten()
                .collect(),
            )
        }),
        Box::new(move || {
            crate::progress::step("Checking outbound HTTPS from Python");
            let mut p = Part::default();
            for py in ["python3", "python"] {
                if let Some(out) = run(py, &["-c", &snippet(PY_SNIPPET)], snippet_offline(py)) {
                    if out.contains("openssl=") {
                        p.push(outbound_finding(
                            "Python outbound",
                            field(&out, "openssl"),
                            Some(&out),
                        ));
                        break;
                    }
                }
            }
            p
        }),
        Box::new(move || {
            crate::progress::step("Checking outbound HTTPS from Ruby");
            let mut p = Part::default();
            if let Some(out) = run(
                "ruby",
                &["-e", &snippet(RUBY_SNIPPET)],
                snippet_offline("ruby"),
            ) {
                if out.contains("openssl=") {
                    p.push(outbound_finding(
                        "Ruby outbound",
                        field(&out, "openssl"),
                        Some(&out),
                    ));
                }
            }
            p
        }),
        // Tunnels and VPNs.
        Box::new(move || {
            crate::progress::step("Checking Java, tunnels and VPNs");
            let mut p = Part::default();
            if let Some(out) = run("cloudflared", &["--version"], off) {
                p.push(cloudflared_finding(&out));
            }
            if let Some(out) = run("tailscale", &["version"], off) {
                p.push(Finding::new(
                    "Tailscale",
                    Status::Partial,
                    format!(
                        "{}: WireGuard data plane is not PQ (no PSK yet, per Tailscale docs); control-plane TLS can be",
                        first_line(&out)
                    ),
                ));
            }
            p
        }),
        // Site-to-site and remote-access VPNs: strongSwan, Libreswan, WireGuard.
        Box::new(move || {
            let run = |cmd: &str, args: &[&str]| run(cmd, args, off);
            Part::of(crate::vpn::audit(&opts.config_root, &run))
        }),
        // Remote Desktop (RDP negotiates, then TLS).
        tls_port(RDP_PORT, format!("RDP (:{RDP_PORT})"), StartTls::Rdp),
        // QUIC/HTTP/3 over UDP/443, when something listens there.
        Box::new(move || {
            let mut p = Part::default();
            if udp_port_listening(443) {
                p.push(tls_finding(
                    "QUIC (:443)",
                    crate::quic::probe("127.0.0.1", 443, Some("localhost"), t),
                ));
            }
            p
        }),
        // Windows: Schannel groups, IIS, PowerShell outbound.
        Box::new(move || {
            crate::progress::step("Checking Windows Schannel and RDP");
            Part::of(crate::windows::audit())
        }),
        // Developer machine: every runtime version, Go CLIs, browsers, OS TLS,
        // VPN apps, SSH keys, running containers.
        Box::new(move || Part::of(crate::workstation::audit(off, t))),
        // Telephony: Asterisk, FreeSWITCH, Kamailio configs.
        Box::new(move || {
            crate::progress::step("Reading telephony configs");
            let openssl_pq = system_lib
                .and_then(version::tls_lib)
                .and_then(|l| l.pq_by_default());
            Part::of(crate::telephony::audit(&opts.config_root, openssl_pq))
        }),
        // Data stores and mail.
        {
            crate::progress::step("Checking databases, Redis and mail");
            tls_port(
                POSTGRES_PORT,
                format!("PostgreSQL (:{POSTGRES_PORT})"),
                StartTls::Postgres,
            )
        },
        tls_port(
            MYSQL_PORT,
            format!("MySQL/MariaDB (:{MYSQL_PORT})"),
            StartTls::Mysql,
        ),
    ];
    for port in REDIS_PORTS {
        jobs.push(Box::new(move || {
            let mut p = Part::default();
            if tls::port_open("127.0.0.1", port) {
                let label = format!("Redis (:{port})");
                // Plaintext Redis answers PING at once; a TLS port says
                // nothing until it gets a ClientHello. Asking first saves
                // waiting out the handshake timeouts on a plaintext port.
                let finding = if tls::answers_redis_ping("127.0.0.1", port) {
                    Finding::new(
                        label,
                        Status::NotPq,
                        "no TLS on this port (plaintext; fine only if it never leaves the box)",
                    )
                } else {
                    match tls::probe("127.0.0.1", port, Some("localhost"), StartTls::None, t) {
                        Ok(r) => tls_finding(&label, Ok(r)),
                        Err(_) => Finding::new(
                            label,
                            Status::NotPq,
                            "no TLS on this port (plaintext; fine only if it never leaves the box)",
                        ),
                    }
                };
                p.probe(port, finding);
            }
            p
        }));
    }
    for port in SMTP_PORTS {
        jobs.push(tls_port(
            port,
            format!("SMTP STARTTLS (:{port})"),
            StartTls::Smtp,
        ));
    }
    // Other databases, brokers and secret stores, on ports that mostly mean
    // one product. A closed port costs one refused connect.
    for (port, name, kind) in LOCAL_SERVICES {
        jobs.push(Box::new(move || {
            let mut p = Part::default();
            if tls::port_open("127.0.0.1", *port) {
                let mut target = crate::target::Target::new(*kind, "127.0.0.1", *port);
                target.label = Some(format!("{name} (:{port})"));
                target.sni = Some("localhost".into());
                p.probe(*port, crate::target::probe(&target, t));
            }
            p
        }));
    }
    // Every other process listening on a TCP port: its TLS stack, from its
    // binary (Go, JVM, OpenSSL, rustls, ...). It also says which ports are
    // reachable from off the box, for the local-only rule.
    let ssh_port = opts.ssh_port;
    let services = std::thread::scope(|s| {
        let services = s.spawn(move || crate::services::audit(ssh_port));
        let parts = crate::par::all(jobs);
        (parts, services.join().expect("a check panicked"))
    });
    let (parts, (services, reach)) = services;

    let mut f = Vec::new();
    let mut probed: Vec<(usize, u16)> = Vec::new();
    for p in parts {
        let base = f.len();
        probed.extend(p.probed.iter().map(|(i, port)| (base + i, *port)));
        f.extend(p.rows);
    }
    f.extend(services);
    apply_reach(&mut f, &probed, &reach);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_policies() {
        let root = std::env::temp_dir().join(format!("pqd-policy-{}", std::process::id()));
        let d = root.join("etc/crypto-policies/back-ends");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::create_dir_all(root.join("etc/crypto-policies/state")).unwrap();
        std::fs::write(root.join("etc/crypto-policies/state/current"), "DEFAULT\n").unwrap();
        // Rocky 9.9: OpenSSL 3.5, but DEFAULT has no ML-KEM.
        std::fs::write(
            d.join("opensslcnf.config"),
            "CipherString = @SECLEVEL=2:...\nGroups = *X25519:secp256r1:X448\n",
        )
        .unwrap();
        assert_eq!(crypto_policy(&root), Some(("DEFAULT".into(), false)));
        let nginx = nginx_finding_with_policy(
            "built with OpenSSL 3.5.9",
            None,
            Some(&("DEFAULT".into(), false)),
        );
        assert_eq!(nginx.status, Status::NotPq);
        assert_eq!(nginx.check, "crypto-policy");
        // CentOS Stream 10: ML-KEM first.
        std::fs::write(
            d.join("opensslcnf.config"),
            "Groups = *?X25519MLKEM768:?x25519_mlkem768/*?X25519\n",
        )
        .unwrap();
        assert_eq!(crypto_policy(&root), Some(("DEFAULT".into(), true)));
        assert!(crypto_policy(std::path::Path::new("/nonexistent-pqd")).is_none());
    }

    #[test]
    fn local_only_rule_for_probed_ports() {
        let mut f = vec![
            Finding::new("Redis (:6379)", Status::NotPq, "no TLS on this port"),
            Finding::new("Vault (:8200)", Status::NotPq, "plaintext").with_check("maybe-tls:vault"),
            Finding::new("etcd (:2379)", Status::NotPq, "plaintext").with_check("maybe-tls:etcd"),
            Finding::new("NATS (:4222)", Status::Unknown, "timed out"),
        ];
        let reach: crate::services::Reach = [(6379, false), (8200, false), (2379, true)].into();
        apply_reach(
            &mut f,
            &[(0, 6379), (1, 8200), (2, 2379), (3, 4222)],
            &reach,
        );
        // A main service keeps its verdict, with a note.
        assert_eq!(f[0].status, Status::NotPq);
        assert!(f[0].detail.contains("loopback only"), "{}", f[0].detail);
        // Another local-only service becomes info, keeping what was seen.
        assert_eq!(f[1].status, Status::Info);
        assert_eq!(
            f[1].detail,
            "local only (loopback), not a verdict: plaintext (seen: not PQ ready)"
        );
        // Reachable from the network, or reach unknown: unchanged.
        assert_eq!(f[2].status, Status::NotPq);
        assert_eq!(f[2].detail, "plaintext");
        assert_eq!(f[3].status, Status::Unknown);
    }

    #[test]
    fn group_test_outputs() {
        // Real outputs: macOS LibreSSL 3.3.6, OpenSSL 3.6.1, OpenSSL with an unknown name.
        assert_eq!(
            classify_group_test("Failed to set groups 'X25519MLKEM768'\n"),
            Some(false)
        );
        assert_eq!(
            classify_group_test("0013A3FD:error:8000003D:system library:BIO_connect:Connection refused\nconnect:errno=61\n"),
            Some(true)
        );
        assert_eq!(
            classify_group_test("Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed\n"),
            Some(false)
        );
        assert_eq!(classify_group_test(""), None);
    }

    #[test]
    fn trace_parsing() {
        assert_eq!(
            trace_kex("fl=1\ntls=TLSv1.3\nkex=X25519MLKEM768\n").as_deref(),
            Some("X25519MLKEM768")
        );
        assert_eq!(trace_kex("tls=TLSv1.3\n"), None);
    }

    #[test]
    fn outbound_uses_negotiated_group_first() {
        let f = outbound_finding("curl", Some("OpenSSL/3.0.13"), Some("kex=X25519MLKEM768"));
        assert_eq!(f.status, Status::Pq);
        let f = outbound_finding("curl", Some("OpenSSL/3.5.1"), Some("kex=X25519"));
        assert_eq!(f.status, Status::NotPq);
        let f = outbound_finding("curl", Some("OpenSSL/3.5.1"), None);
        assert_eq!(f.status, Status::Pq);
        let f = outbound_finding("curl", Some("OpenSSL/3.0.13"), Some("error=timeout"));
        assert_eq!(f.status, Status::NotPq);
        let f = outbound_finding("curl", Some("LibreSSL/3.3.6"), None);
        assert_eq!(f.status, Status::NotPq);
        let f = outbound_finding("curl", Some("LibreSSL/4.1.0"), None);
        assert_eq!(f.status, Status::NotPq);
        assert!(f.detail.contains("LibreSSL 4.3+"), "{}", f.detail);
        let f = outbound_finding("curl", Some("LibreSSL/4.4.0"), None);
        assert_eq!(f.status, Status::Pq);
        let pg = tls_finding(
            "PostgreSQL (:5432)",
            Err(anyhow::anyhow!(
                "TLS handshake failed: PostgreSQL server has SSL turned off"
            )),
        );
        assert_eq!(pg.status, Status::NotPq);
        assert!(pg.detail.contains("SSL turned off"), "heal matches on this");
    }

    fn tls_probe(
        pq_only: Result<String, crate::tls::HandshakeOutcome>,
        default_group: Option<&str>,
    ) -> TlsProbe {
        TlsProbe {
            endpoint: "x:443".into(),
            cert: None,
            chain: Default::default(),
            client_auth_schemes: None,
            pq_only,
            default_group: default_group.map(str::to_string),
            protocol: Some("TLSv1_3".into()),
            auth_scheme: None,
            server: None,
            mlkem1024: None,
            mlkem1024_preferred: None,
            mlkem768: None,
            tls12: None,
            group_probes: Vec::new(),
            headers: Vec::new(),
            quic: false,
        }
    }

    #[test]
    fn closed_pq_hello_needs_a_classical_success_for_not_pq() {
        use crate::tls::HandshakeOutcome;
        let with_classical = tls_finding(
            "tls x:443",
            Ok(tls_probe(
                Err(HandshakeOutcome::ClosedBeforeReply),
                Some("X25519"),
            )),
        );
        assert_eq!(with_classical.status, Status::NotPq);
        assert!(
            with_classical
                .detail
                .contains("classical hello completes (X25519); PQ-only hello: connection closed before any TLS reply"),
            "{}",
            with_classical.detail
        );
        assert!(!with_classical.detail.contains("refused"));

        let alone = tls_finding(
            "tls x:443",
            Ok(tls_probe(Err(HandshakeOutcome::ResetBeforeReply), None)),
        );
        assert_eq!(alone.status, Status::Unknown);
        assert!(alone
            .detail
            .contains("connection reset before any TLS reply"));
        assert!(!alone.detail.contains("classical only"));
    }

    #[test]
    fn httpie_python_from_shebang() {
        assert_eq!(
            shebang_python("#!/opt/homebrew/Cellar/httpie/3.2.4_7/libexec/bin/python\n").as_deref(),
            Some("/opt/homebrew/Cellar/httpie/3.2.4_7/libexec/bin/python")
        );
        assert_eq!(
            shebang_python("#!/usr/bin/env python3\n").as_deref(),
            Some("python3")
        );
        assert_eq!(
            shebang_python("#!/usr/bin/env -S python3 -E\n").as_deref(),
            Some("python3")
        );
        assert_eq!(shebang_python("#!/bin/sh\nexec foo\n"), None);
        assert_eq!(shebang_python("\x7fELF..."), None);
    }

    #[test]
    fn nginx_curve_pinning() {
        let dump = "# configuration file /etc/nginx/nginx.conf:\n\
                    ssl_ecdh_curve prime256v1:secp384r1;\n\
                    # ssl_ecdh_curve X25519MLKEM768;\n";
        assert_eq!(nginx_curves(dump), ["prime256v1:secp384r1"]);
        let one_line = "server { listen 8443 ssl; ssl_ecdh_curve prime256v1; }\n";
        assert_eq!(nginx_curves(one_line), ["prime256v1"]);
        let f = nginx_finding("built with OpenSSL 3.5.1", Some(dump));
        assert_eq!(f.status, Status::NotPq);

        let ok =
            "# configuration file /etc/nginx/nginx.conf:\nssl_ecdh_curve X25519MLKEM768:X25519;\n";
        assert_eq!(
            nginx_finding("built with OpenSSL 3.5.1", Some(ok)).status,
            Status::Pq
        );
        assert_eq!(
            nginx_finding("built with OpenSSL 3.0.2", None).status,
            Status::NotPq
        );
        assert_eq!(
            nginx_finding("built with OpenSSL 3.0.2\nrunning with OpenSSL 3.5.4", None).status,
            Status::Pq
        );
    }

    #[test]
    fn ssh_client_versions() {
        assert_eq!(
            ssh_client_finding("OpenSSH_10.0p2, OpenSSL 3.5.1").status,
            Status::Pq
        );
        assert_eq!(
            ssh_client_finding("OpenSSH_9.6p1 Ubuntu-3ubuntu13").status,
            Status::Pq
        );
        let old = ssh_client_finding("OpenSSH_8.8p1");
        assert_eq!(old.status, Status::NotPq);
        assert!(
            old.detail.contains("no PQ key exchange in this version"),
            "{}",
            old.detail
        );
        let sntrup = ssh_client_finding("OpenSSH_8.9p1");
        assert_eq!(sntrup.status, Status::NotPq);
        assert!(
            sntrup.detail.contains(
                "has sntrup761x25519 but prefers ECDH, so it is not used by default. Upgrade to 9.0+ or put sntrup761x25519-sha512 first in KexAlgorithms"
            ),
            "{}",
            sntrup.detail
        );
        let nine = ssh_client_finding("OpenSSH_9.0p1");
        assert_eq!(nine.status, Status::Pq);
        assert!(
            nine.detail.contains("offers sntrup761x25519 by default"),
            "{}",
            nine.detail
        );
        let nine_nine = ssh_client_finding("OpenSSH_9.9p1");
        assert_eq!(nine_nine.status, Status::Pq);
        assert!(
            nine_nine
                .detail
                .contains("offers mlkem768x25519-sha256 by default"),
            "{}",
            nine_nine.detail
        );
    }

    #[test]
    fn cloudflared_versions() {
        assert_eq!(
            cloudflared_finding("cloudflared version 2025.11.1 (built 2025-11-20)").status,
            Status::Pq
        );
        assert_eq!(
            cloudflared_finding("cloudflared version 2023.2.1 (built 2023-02-10)").status,
            Status::Partial
        );
    }
}
