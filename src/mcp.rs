//! `pq-doctor mcp`: a minimal stdio Model Context Protocol (MCP) server.
//!
//! It exposes the read-only audit and verification commands to AI agents. The
//! server speaks newline-delimited JSON-RPC 2.0 on stdin/stdout and runs the
//! same binary for each tool call, so every tool inherits pq-doctor's network
//! gate, air-gap policy, limits and output formats.

use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::process::{Command, Stdio};

use anyhow::Result;
use serde_json::{json, Value};

const SERVER_NAME: &str = "pq-doctor";
const DEFAULT_PROTOCOL: &str = "2024-11-05";
const DOCS_URL: &str = "https://fakiolinho.github.io/pq-doctor/";
const MAX_REQUEST_LINE: usize = 4 << 20;
const MAX_CHILD_OUTPUT: usize = 4 << 20;

/// Serve MCP over stdin/stdout until stdin closes.
pub fn serve() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_io(BufReader::new(stdin.lock()), stdout.lock())
}

/// Serve MCP over arbitrary readers/writers (used by tests).
fn read_limited_line<R: BufRead>(input: &mut R, out: &mut Vec<u8>) -> io::Result<bool> {
    out.clear();
    let mut too_long = false;
    loop {
        let buf = input.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if out.len() + take > MAX_REQUEST_LINE {
            too_long = true;
        } else {
            out.extend_from_slice(&buf[..take]);
        }
        input.consume(take);
        if done {
            break;
        }
    }
    Ok(too_long)
}

pub fn serve_io<R: BufRead, W: Write>(mut input: R, mut output: W) -> Result<()> {
    let mut raw = Vec::new();
    loop {
        let too_long = read_limited_line(&mut input, &mut raw)?;
        if raw.is_empty() && !too_long {
            break;
        }
        if too_long {
            let response = rpc_error(Value::Null, -32600, "request line too large");
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
            continue;
        }
        let line = String::from_utf8_lossy(&raw);
        if line.trim().is_empty() {
            continue;
        }
        let Some(response) = handle_line(&line) else {
            continue;
        };
        serde_json::to_writer(&mut output, &response)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}

/// Handle one JSON-RPC line. Returns `None` for notifications.
pub fn handle_line(line: &str) -> Option<Value> {
    let request: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(rpc_error(Value::Null, -32700, format!("parse error: {e}")));
        }
    };
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str);
    let Some(method) = method else {
        return id.map(|id| rpc_error(id, -32600, "invalid request: missing method"));
    };
    // Notifications have no id and never receive a response.
    let id = id?;
    let params = request.get("params").cloned().unwrap_or(Value::Null);

    let result = match method {
        "initialize" => {
            let protocol = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_PROTOCOL);
            Ok(json!({
                "protocolVersion": protocol,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "title": "pq-doctor",
                    "version": env!("CARGO_PKG_VERSION"),
                    "websiteUrl": DOCS_URL,
                },
                "instructions": "pq-doctor audits engines, endpoints, images, Kubernetes, cloud configs, packet captures, mobile apps and source code for post-quantum readiness. Tools are read-only and offline by default; network use only happens through explicit probe/online/live/index arguments. Use pq_doctor_verify to check signed evidence packs and attestations offline, and pq_doctor_index to query measured verdicts in the public Post-Quantum Index."
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools() })),
        "tools/call" => call_tool(&params),
        "resources/list" => Ok(json!({ "resources": [], "resourceTemplates": [] })),
        "prompts/list" => Ok(json!({ "prompts": [] })),
        "logging/setLevel" => Ok(json!({})),
        _ => Err((-32601, format!("method not found: {method}"))),
    };

    Some(match result {
        Ok(value) => rpc_result(id, value),
        Err((code, message)) => rpc_error(id, code, message),
    })
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

fn call_tool(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "tools/call needs a tool name".to_string()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return Err((-32602, "tools/call arguments must be an object".to_string()));
    }
    match name {
        "pq_doctor_info" => Ok(tool_text(
            serde_json::to_string_pretty(&info()).unwrap_or_else(|_| "{}".to_string()),
            false,
        )),
        "pq_doctor_scan" => {
            let mut args = vec![
                "scan".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            if bool_arg(&arguments, "online", false).map_err(invalid)? {
                args.push("--online".to_string());
            }
            if bool_arg(&arguments, "verbose", false).map_err(invalid)? {
                args.push("--verbose".to_string());
            }
            if bool_arg(&arguments, "redact", false).map_err(invalid)? {
                args.push("--redact".to_string());
            }
            if let Some(profile) = profile_arg(&arguments).map_err(invalid)? {
                args.extend(["--profile".to_string(), profile]);
            }
            if let Some(asset) = opt_string(&arguments, "asset").map_err(invalid)? {
                args.extend(["--asset".to_string(), asset]);
            }
            Ok(run_tool(args, &[0]))
        }
        "pq_doctor_probe" => {
            let targets = string_array(&arguments, "targets", true).map_err(invalid)?;
            let mut args = vec![
                "probe".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            if let Some(profile) = profile_arg(&arguments).map_err(invalid)? {
                args.extend(["--profile".to_string(), profile]);
            }
            if let Some(timeout) = int_arg(&arguments, "timeout", 1, 300).map_err(invalid)? {
                args.extend(["--timeout".to_string(), timeout.to_string()]);
            }
            if let Some(asset) = opt_string(&arguments, "asset").map_err(invalid)? {
                args.extend(["--asset".to_string(), asset]);
            }
            if bool_arg(&arguments, "redact", false).map_err(invalid)? {
                args.push("--redact".to_string());
            }
            args.push("--".to_string());
            args.extend(targets);
            Ok(run_tool(args, &[0]))
        }
        "pq_doctor_code" => {
            let mut args = vec![
                "code".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            let path = opt_string(&arguments, "path")
                .map_err(invalid)?
                .unwrap_or_else(|| ".".to_string());
            if let Some(profile) = profile_arg(&arguments).map_err(invalid)? {
                args.extend(["--profile".to_string(), profile]);
            }
            if let Some(asset) = opt_string(&arguments, "asset").map_err(invalid)? {
                args.extend(["--asset".to_string(), asset]);
            }
            if bool_arg(&arguments, "redact", false).map_err(invalid)? {
                args.push("--redact".to_string());
            }
            args.push("--".to_string());
            args.push(path);
            Ok(run_tool(args, &[0]))
        }
        "pq_doctor_keys" => {
            let mut args = vec![
                "keys".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            if bool_arg(&arguments, "redact", false).map_err(invalid)? {
                args.push("--redact".to_string());
            }
            let paths = string_array(&arguments, "paths", false).map_err(invalid)?;
            if !paths.is_empty() {
                args.push("--".to_string());
                args.extend(paths);
            }
            Ok(run_tool(args, &[0]))
        }
        "pq_doctor_signatures" => {
            let targets = string_array(&arguments, "targets", true).map_err(invalid)?;
            let mut args = vec![
                "signatures".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            if let Some(timeout) = int_arg(&arguments, "timeout", 1, 300).map_err(invalid)? {
                args.extend(["--timeout".to_string(), timeout.to_string()]);
            }
            if let Some(sni) = opt_string(&arguments, "sni").map_err(invalid)? {
                args.extend(["--sni".to_string(), sni]);
            }
            if let Some(asset) = opt_string(&arguments, "asset").map_err(invalid)? {
                args.extend(["--asset".to_string(), asset]);
            }
            if bool_arg(&arguments, "redact", false).map_err(invalid)? {
                args.push("--redact".to_string());
            }
            args.push("--".to_string());
            args.extend(targets);
            Ok(run_tool(args, &[0]))
        }
        "pq_doctor_index" => {
            let product = required_string(&arguments, "product").map_err(invalid)?;
            let mut args = vec!["index".to_string(), product];
            if let Some(version) = opt_string(&arguments, "version").map_err(invalid)? {
                args.push(version);
            }
            args.push("--json".to_string());
            if let Some(source) = opt_string(&arguments, "source").map_err(invalid)? {
                args.extend(["--source".to_string(), source]);
            }
            Ok(run_tool(args, &[0]))
        }
        "pq_doctor_verify" => {
            let pack = required_string(&arguments, "pack").map_err(invalid)?;
            let mut args = vec![
                "verify".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            if let Some(key) = opt_string(&arguments, "key").map_err(invalid)? {
                args.extend(["--key".to_string(), key]);
            }
            if let Some(key) = opt_string(&arguments, "assessor_key").map_err(invalid)? {
                args.extend(["--assessor-key".to_string(), key]);
            }
            if let Some(file) = opt_string(&arguments, "transparency").map_err(invalid)? {
                args.extend(["--transparency".to_string(), file]);
            }
            if let Some(key) = opt_string(&arguments, "transparency_key").map_err(invalid)? {
                args.extend(["--transparency-key".to_string(), key]);
            }
            if let Some(file) = opt_string(&arguments, "policy").map_err(invalid)? {
                args.extend(["--policy".to_string(), file]);
            }
            if bool_arg(&arguments, "live", false).map_err(invalid)? {
                args.extend(["--live".to_string(), "--online".to_string()]);
            }
            args.push("--".to_string());
            args.push(pack);
            Ok(run_tool(args, &[0, 2]))
        }
        "pq_doctor_verify_report" => {
            let file = required_string(&arguments, "file").map_err(invalid)?;
            let mut args = vec![
                "verify-report".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ];
            if let Some(key) = opt_string(&arguments, "key").map_err(invalid)? {
                args.extend(["--key".to_string(), key]);
            }
            args.push("--".to_string());
            args.push(file);
            Ok(run_tool(args, &[0, 2]))
        }
        _ => Err((-32602, format!("unknown tool: {name}"))),
    }
}

fn invalid(message: String) -> (i64, String) {
    (-32602, message)
}

fn opt_string(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.clone())),
        Some(Value::String(_)) => Err(format!("{key} must not be empty")),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

fn required_string(args: &Value, key: &str) -> Result<String, String> {
    opt_string(args, key)?.ok_or_else(|| format!("{key} is required"))
}

fn bool_arg(args: &Value, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn int_arg(args: &Value, key: &str, min: u64, max: u64) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("{key} must be an integer"))?;
            if n < min || n > max {
                return Err(format!("{key} must be between {min} and {max}"));
            }
            Ok(Some(n))
        }
    }
}

fn profile_arg(args: &Value) -> Result<Option<String>, String> {
    match opt_string(args, "profile")? {
        None => Ok(None),
        Some(p) if p == "pq" || p == "cnsa2" => Ok(Some(p)),
        Some(p) => Err(format!("profile must be \"pq\" or \"cnsa2\", got {p:?}")),
    }
}

fn string_array(args: &Value, key: &str, required: bool) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) if !required => Ok(Vec::new()),
        None | Some(Value::Null) => Err(format!("{key} is required")),
        Some(Value::Array(items)) => {
            if items.is_empty() && required {
                return Err(format!("{key} must contain at least one value"));
            }
            items
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_string)
                        .ok_or_else(|| format!("{key} must contain non-empty strings"))
                })
                .collect()
        }
        Some(_) => Err(format!("{key} must be an array of strings")),
    }
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn run_tool(args: Vec<String>, ok_exit_codes: &[i32]) -> Value {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return tool_text(format!("failed to locate pq-doctor binary: {e}"), true),
    };
    let mut child = match Command::new(exe)
        .args(&args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return tool_text(format!("failed to run pq-doctor: {e}"), true),
    };
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(p) = out_pipe {
            let _ = p.take(MAX_CHILD_OUTPUT as u64 + 1).read_to_end(&mut v);
        }
        let truncated = v.len() > MAX_CHILD_OUTPUT;
        v.truncate(MAX_CHILD_OUTPUT);
        (v, truncated)
    });
    let err_thread = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(p) = err_pipe {
            let _ = p.take(MAX_CHILD_OUTPUT as u64 + 1).read_to_end(&mut v);
        }
        let truncated = v.len() > MAX_CHILD_OUTPUT;
        v.truncate(MAX_CHILD_OUTPUT);
        (v, truncated)
    });
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => return tool_text(format!("failed to wait for pq-doctor: {e}"), true),
    };
    let (out_bytes, out_truncated) = out_thread.join().unwrap_or_default();
    let (err_bytes, err_truncated) = err_thread.join().unwrap_or_default();
    let code = status.code().unwrap_or(1);
    let mut stdout = String::from_utf8_lossy(&out_bytes).trim_end().to_string();
    let mut stderr = String::from_utf8_lossy(&err_bytes).trim_end().to_string();
    if out_truncated {
        stdout.push_str("\n[stdout truncated]");
    }
    if err_truncated {
        stderr.push_str("\n[stderr truncated]");
    }
    if ok_exit_codes.contains(&code) && !stdout.is_empty() {
        return tool_text(stdout, false);
    }
    let mut message = format!("pq-doctor exited with status {code}");
    if !stdout.is_empty() {
        message.push_str("\nstdout:\n");
        message.push_str(&stdout);
    }
    if !stderr.is_empty() {
        message.push_str("\nstderr:\n");
        message.push_str(&stderr);
    }
    tool_text(message, true)
}

fn info() -> Value {
    json!({
        "name": SERVER_NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Post-quantum readiness audit: transport key exchange, endpoints, images, Kubernetes, cloud policies, packet captures, mobile apps, source/deployment configs and signed evidence.",
        "docs": DOCS_URL,
        "source": "https://github.com/fakiolinho/pq-doctor",
        "scope": {
            "measured": "Transport key exchange (hybrid ML-KEM / X25519MLKEM768 and SSH mlkem768x25519-sha256) by scan/probe; live certificate, presented certificate-chain and handshake signature readiness with pq_doctor_signatures (also folded into v2-v4 attestations), certificate/SSH/JWK/PEM public-key files with pq_doctor_keys, and source-level crypto API use, data-at-rest symmetric encryption and key-custody references with pq_doctor_code.",
            "not_graded": "Trust-anchor and revocation validation of certificate chains, client certificates, signing private keys and signed-artifact verification, PKCS#12/JCEKS/BCFKS keystore contents, deployed KMS/HSM key specs, hardware modules, application runtime keys and deployed data-at-rest settings are reported or left explicitly out of scope."
        },
        "tools": tools().iter().filter_map(|t| t.get("name").and_then(Value::as_str)).collect::<Vec<_>>()
    })
}

fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "pq_doctor_info",
            "description": "Return pq-doctor's version, documentation, scope and available MCP tools. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_scan",
            "description": "Audit this machine from the inside for post-quantum readiness and return the pq-doctor JSON report. Read-only, no root by default; offline unless online=true (one HTTPS request per outbound runtime).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "online": { "type": "boolean", "default": false, "description": "Opt into outbound HTTPS checks (pq.cloudflareresearch.com and gh login hosts)." },
                    "verbose": { "type": "boolean", "default": false, "description": "List every installed runtime version and container." },
                    "profile": { "type": "string", "enum": ["pq", "cnsa2", "fips"], "default": "pq", "description": "Readiness profile: pq (any ML-KEM key exchange) or cnsa2 (CNSA 2.0 key establishment)." },
                    "asset": { "type": "string", "description": "Optional asset name for the report (default: hostname)." },
                    "redact": { "type": "boolean", "default": false, "description": "Redact hostnames, paths and account details from the report." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_probe",
            "description": "Probe explicitly named endpoints (TLS, SSH, IKE, QUIC, databases, mail, etc.) for post-quantum readiness and return the pq-doctor JSON report. Contacts only the targets listed in the call.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "description": "Targets like https://example.com, host:5432, ssh://host, quic://host, ike://vpn.example.com."
                    },
                    "timeout": { "type": "integer", "minimum": 1, "maximum": 300, "default": 5, "description": "Per-connection timeout in seconds." },
                    "profile": { "type": "string", "enum": ["pq", "cnsa2", "fips"], "default": "pq" },
                    "asset": { "type": "string" },
                    "redact": { "type": "boolean", "default": false }
                },
                "required": ["targets"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_code",
            "description": "Audit a repository's source code and deployment configs (IaC, Dockerfiles, Compose, Kubernetes/Helm, nginx/Apache/HAProxy, TLS pins, database TLS, runtime versions, PQ libraries) for post-quantum gaps. Read-only; never applies fixes. Returns the pq-doctor JSON report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "default": ".", "description": "Repository or directory to scan." },
                    "profile": { "type": "string", "enum": ["pq", "cnsa2", "fips"], "default": "pq" },
                    "asset": { "type": "string" },
                    "redact": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_keys",
            "description": "Inventory PEM/DER certificate files, PEM public keys, SSH public keys/certificates, JWK/JWKS metadata and keystore/truststore metadata for post-quantum signature readiness: grades certificate key/signature algorithms, SSH key/certificate leaf and CA algorithms, JWK kty/alg metadata and JKS private-key chains (JKS parsed without passwords; PKCS#12/JCEKS/BCFKS metadata-only; JWK key material is never printed); read-only, offline, never decrypts private keys. Returns the pq-doctor JSON report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Files or directories to scan (default: current directory)."
                    },
                    "redact": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_signatures",
            "description": "Grade live TLS certificate keys, certificate signatures and handshake signatures, presented certificate-chain links/validity/hostname, client-certificate request signature schemes (no trust-anchor or revocation validation; no client certificate sent), and SSH host-key algorithms for post-quantum readiness. Completes read-only handshakes with no application data; contacts only the targets listed in the call. Returns the pq-doctor JSON report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "description": "Targets like https://example.com, host:5432, ssh://host."
                    },
                    "sni": { "type": "string", "description": "SNI to send instead of the target host name." },
                    "timeout": { "type": "integer", "minimum": 1, "maximum": 300, "default": 5, "description": "Per-connection timeout in seconds." },
                    "asset": { "type": "string" },
                    "redact": { "type": "boolean", "default": false }
                },
                "required": ["targets"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_index",
            "description": "Look up a product version in the public Post-Quantum Index (https://postquantumindex.org/data/v1/index.json) and return the measured verdict, evidence page and signed receipt links as JSON. Contacts only the index host unless source points to a local dataset file. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "product": { "type": "string", "description": "Product id or name, e.g. nginx, python, postgresql." },
                    "version": { "type": "string", "description": "Version line, e.g. 1.31; defaults to the newest measured line." },
                    "source": { "type": "string", "description": "Optional URL or local path of the compact v1 index JSON." }
                },
                "required": ["product"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_verify",
            "description": "Verify a signed pq-doctor evidence/attestation pack offline and return the locked verify --json verdict (verified, signer, pq_cosignature, attestation, assessor, transparency, live, policy, format, window, files, problems). A verified:false verdict is a normal result; unreadable input/usage failure is an error.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pack": { "type": "string", "description": "Path to the signed evidence or attestation .zip pack." },
                    "key": { "type": "string", "description": "Expected Ed25519 signer key or fingerprint." },
                    "assessor_key": { "type": "string", "description": "Expected independent assessor key or fingerprint." },
                    "transparency": { "type": "string", "description": "Optional signed transparency/revocation statement JSON path." },
                    "transparency_key": { "type": "string", "description": "Expected transparency signer key or fingerprint." },
                    "policy": { "type": "string", "description": "Optional local pq-doctor-policy/1 policy JSON path." },
                    "live": { "type": "boolean", "default": false, "description": "Re-probe subject.targets recorded in an attestation and compare verdicts. Opt-in network use; requires online access." }
                },
                "required": ["pack"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "pq_doctor_verify_report",
            "description": "Verify a signed --json pq-doctor report offline (Ed25519 signature, optional ML-DSA-65 co-signature and signer) and return the pq-doctor JSON verdict.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Path to the signed JSON report." },
                    "key": { "type": "string", "description": "Expected Ed25519 signer key or fingerprint." }
                },
                "required": ["file"],
                "additionalProperties": false
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_echoes_protocol_and_exposes_tools() {
        let init = handle_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init["result"]["serverInfo"]["name"], "pq-doctor");
        assert_eq!(
            init["result"]["capabilities"]["tools"]["listChanged"],
            false
        );

        let list = handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            names,
            [
                "pq_doctor_info",
                "pq_doctor_scan",
                "pq_doctor_probe",
                "pq_doctor_code",
                "pq_doctor_keys",
                "pq_doctor_signatures",
                "pq_doctor_index",
                "pq_doctor_verify",
                "pq_doctor_verify_report"
            ]
        );
    }

    #[test]
    fn info_tool_and_notifications() {
        let response = handle_line(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pq_doctor_info","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(response["result"]["isError"], false);
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        let value: Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["name"], "pq-doctor");
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));

        assert!(handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
        let bad = handle_line("not json").unwrap();
        assert_eq!(bad["error"]["code"], -32700);
    }

    #[test]
    fn tool_argument_errors_are_reported() {
        let response = handle_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pq_doctor_probe","arguments":{"targets":[]}}}"#,
        )
        .unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("at least one"));
    }
    #[test]
    fn index_tool_requires_product() {
        let response = handle_line(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"pq_doctor_index","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("product"));
    }

    #[test]
    fn code_tool_cannot_inject_write_flag_through_path() {
        let response = handle_line(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"pq_doctor_code","arguments":{"path":"--write"}}}"#,
        )
        .unwrap();
        assert_eq!(response["result"]["isError"], true, "{response}");
    }
}
