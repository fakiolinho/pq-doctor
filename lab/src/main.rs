#![forbid(unsafe_code)]

mod api;
mod config;
mod http;
mod openapi;
mod shared;
mod state;
mod tls;

use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::http::{ParsedRequest, Response};
use crate::shared::Host;
use crate::state::{
    new_request_id, AppState, RateInfo, RateKey, CONNECTION_TIMEOUT, HANDSHAKE_TIMEOUT,
    MAX_CONNECTIONS,
};
use crate::tls::TapStream;

fn print_usage() {
    eprintln!(
        "pq-lab {}\n\nUsage:\n  pq-lab --config <config.toml>   run the service\n  pq-lab openapi                 print the OpenAPI 3.1 document\n  pq-lab --version               print the version\n",
        env!("PQ_LAB_VERSION")
    );
}

fn log_line(endpoint: &str, status: u16, duration: Duration, handshake: &str) {
    let line = json!({
        "time": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "endpoint": endpoint,
        "status": status,
        "duration_ms": duration.as_millis() as u64,
        "handshake": handshake,
    });
    println!("{line}");
}

struct ConnLog {
    endpoint: String,
    status: u16,
    handshake: String,
}

impl ConnLog {
    fn new(endpoint: &str, status: u16, handshake: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            status,
            handshake: handshake.to_string(),
        }
    }
}

struct ConnGuard {
    state: Arc<AppState>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    source_key: RateKey,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.release_source(self.source_key);
        self.state
            .open_connections
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("openapi") {
        println!("{}", openapi::openapi_json());
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "pq-lab {} commit {} built {}",
            env!("PQ_LAB_VERSION"),
            env!("PQ_LAB_COMMIT"),
            env!("PQ_LAB_BUILD_TIME")
        );
        return Ok(());
    }
    let config_path = if let Some(p) = args.iter().position(|a| a == "--config") {
        args.get(p + 1).cloned().context("--config needs a path")?
    } else if let Some(a) = args.iter().skip(1).find(|a| a.starts_with("--config=")) {
        a["--config=".len()..].to_string()
    } else {
        print_usage();
        anyhow::bail!("no --config given");
    };

    let cfg = Config::load(std::path::Path::new(&config_path))?;
    let listen_addr = cfg.listen.clone();
    let metrics_addr = cfg.metrics_listen.clone();
    let state = AppState::new(cfg)?;

    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("binding {listen_addr}"))?;
    let metrics_listener = TcpListener::bind(&metrics_addr)
        .await
        .with_context(|| format!("binding metrics {metrics_addr}"))?;
    eprintln!(
        "pq-lab listening on {listen_addr}; metrics on {metrics_addr}; OpenSSL {}",
        tls::openssl_version_string()
    );

    // Metrics listener: loopback only, separate from the public listener.
    {
        let state = state.clone();
        tokio::spawn(async move {
            metrics_loop(state, metrics_listener).await;
        });
    }

    // Certificate reload: without dropping open connections.
    {
        let state = state.clone();
        tokio::spawn(async move {
            reload_loop(state).await;
        });
    }

    // Hourly counters flush to the one file.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3600));
            tick.tick().await;
            loop {
                tick.tick().await;
                if let Err(e) = state.flush_counters() {
                    eprintln!("counters flush failed: {e:#}");
                }
            }
        });
    }

    let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = Box::pin(shutdown_signal());

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                let Some(source_key) = state.try_acquire_source(peer.ip()) else {
                    drop(stream);
                    continue;
                };
                let rate = state.rate_limit(peer.ip());
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        state.release_source(source_key);
                        drop(stream);
                        continue;
                    }
                };
                state.open_connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let guard = ConnGuard {
                    state: state.clone(),
                    _permit: permit,
                    source_key,
                };
                let state2 = state.clone();
                let peer_ip = peer.ip();
                tokio::spawn(async move {
                    let started = Instant::now();
                    let log = match tokio::time::timeout(
                        CONNECTION_TIMEOUT,
                        handle_connection(state2.clone(), stream, rate, peer_ip),
                    )
                    .await
                    {
                        Ok(l) => l,
                        Err(_) => ConnLog::new("unknown", 0, "timeout"),
                    };
                    log_line(&log.endpoint, log.status, started.elapsed(), &log.handshake);
                    drop(guard);
                });
            }
        }
    }
    drop(listener);
    // Graceful shutdown: finish open connections within 5 s.
    let deadline = Instant::now() + Duration::from_secs(5);
    while state
        .open_connections
        .load(std::sync::atomic::Ordering::Relaxed)
        > 0
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = state.flush_counters();
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).ok();
        let mut int = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async { if let Some(s) = term.as_mut() { s.recv().await; } else { std::future::pending::<()>().await; } } => {}
            _ = async { if let Some(s) = int.as_mut() { s.recv().await; } else { std::future::pending::<()>().await; } } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn metrics_loop(state: Arc<AppState>, listener: TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n = match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await
            {
                Ok(Ok(n)) => n,
                _ => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("");
            let (status, body) = if path == "/metrics" {
                ("200 OK", state.prometheus())
            } else {
                ("404 Not Found", "not found\n".to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

async fn reload_loop(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    tick.tick().await;
    #[cfg(unix)]
    let mut hup = {
        use tokio::signal::unix::{signal, SignalKind};
        signal(SignalKind::hangup()).ok()
    };
    loop {
        #[cfg(unix)]
        let triggered = if let Some(sig) = hup.as_mut() {
            tokio::select! {
                _ = tick.tick() => false,
                _ = sig.recv() => true,
            }
        } else {
            tick.tick().await;
            false
        };
        #[cfg(not(unix))]
        let triggered = {
            tick.tick().await;
            false
        };
        let current = state.tls();
        if !triggered && !tls::stamp_changed(&state.cfg, &current) {
            continue;
        }
        match tls::load_tls(&state.cfg) {
            Ok(new_state) => {
                if let Ok(roots) = state::load_roots(&state.cfg.roots_dir) {
                    *state.roots.write().unwrap() = roots;
                }
                *state.tls.write().unwrap() = Arc::new(new_state);
                *state.reload_error.lock().unwrap() = None;
                eprintln!("certificates reloaded");
            }
            Err(e) => {
                let msg = format!("{e:#}");
                *state.reload_error.lock().unwrap() =
                    Some("certificate reload failed; see server logs".to_string());
                eprintln!("certificate reload failed: {msg}");
            }
        }
    }
}

async fn handle_connection(
    state: Arc<AppState>,
    mut stream: TcpStream,
    mut rate: RateInfo,
    peer_ip: std::net::IpAddr,
) -> ConnLog {
    let _ = stream.set_nodelay(true);

    // 1. First TLS record: 2 s handshake limit shared with the TLS accept,
    // 16 KB cap, parsed before OpenSSL sees it.
    let handshake_deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let record = match tokio::time::timeout_at(
        handshake_deadline,
        tls::read_first_record(&mut stream),
    )
    .await
    {
        Err(_) => return ConnLog::new("unknown", 0, "timeout"),
        Ok(None) => return ConnLog::new("unknown", 0, "not_tls"),
        Ok(Some(r)) => r,
    };
    let ch = match tls::client_hello_from_record(&record) {
        Some(ch) => ch,
        None => return ConnLog::new("unknown", 0, "not_client_hello"),
    };
    let sni = ch.sni.clone();
    let host = sni.as_deref().and_then(|s| shared::shared().by_hostname(s));
    let Some(host) = host else {
        let _ = stream.write_all(tls::HANDSHAKE_FAILURE_ALERT).await;
        let outcome = if sni.is_none() {
            "no_sni"
        } else {
            "unknown_sni"
        };
        return ConnLog::new("unknown", 0, outcome);
    };
    let endpoint = host.id.clone();

    let offered_hybrid = ch.groups.iter().any(|g| {
        let name = pq_doctor::parser::group_name(*g);
        shared::is_hybrid_group(&name)
    });
    let offered_mldsa = ch
        .sig_algs
        .iter()
        .chain(ch.sig_algs_cert.iter().flatten())
        .any(|s| matches!(s, 0x0904..=0x0906));

    let tls_state = state.tls();
    let Some(ep_tls) = tls_state.by_id.get(&host.id).cloned() else {
        return ConnLog::new(&endpoint, 0, "no_tls_context");
    };
    let chosen_group = tls::select_group(host, &ch.groups);
    let ctx = chosen_group
        .and_then(|g| ep_tls.group_ctxs.get(g))
        .map(Arc::clone)
        .unwrap_or_else(|| ep_tls.ctx.clone());
    let ssl = match tls::make_ssl(&ctx) {
        Ok(s) => s,
        Err(_) => return ConnLog::new(&endpoint, 0, "failed"),
    };
    let (tap, client_seen, server_seen) = TapStream::new(stream, record);
    let mut tls_stream = match tokio_openssl::SslStream::new(ssl, tap) {
        Ok(s) => s,
        Err(_) => return ConnLog::new(&endpoint, 0, "failed"),
    };
    let hs_started = Instant::now();
    let accept = tokio::time::timeout_at(handshake_deadline, async {
        let pinned = Pin::new(&mut tls_stream);
        pinned.accept().await
    })
    .await;
    match accept {
        Err(_) => {
            state.record_counters(&endpoint, false, offered_hybrid, offered_mldsa);
            state.record_handshake(&endpoint, "failed", hs_started.elapsed());
            return ConnLog::new(&endpoint, 0, "timeout");
        }
        Ok(Err(_)) => {
            state.record_counters(&endpoint, false, offered_hybrid, offered_mldsa);
            state.record_handshake(&endpoint, "failed", hs_started.elapsed());
            return ConnLog::new(&endpoint, 0, "failed");
        }
        Ok(Ok(())) => {}
    }

    let client_bytes = client_seen.lock().map(|b| b.clone()).unwrap_or_default();
    let server_bytes = server_seen.lock().map(|b| b.clone()).unwrap_or_default();
    let wire = tls::analyze_wire(&client_bytes, &server_bytes);
    let handshake = api::build_handshake(host, &ch, &wire, &ep_tls);
    state.record_counters(&endpoint, true, offered_hybrid, offered_mldsa);
    state.record_handshake(&endpoint, "ok", hs_started.elapsed());

    // HTTP over the same connection within the 5 s total budget.
    let request = match tokio::time::timeout(
        Duration::from_secs(2),
        http::read_request(&mut tls_stream, 8192),
    )
    .await
    {
        Err(_) => return ConnLog::new(&endpoint, 0, "timeout"),
        Ok(ParsedRequest::Empty) => return ConnLog::new(&endpoint, 0, "ok"),
        Ok(ParsedRequest::BadRequest) => {
            let resp = ResponseError::bad_request();
            let _ = write_response(&mut tls_stream, &resp, host, rate, "GET").await;
            return ConnLog::new(&endpoint, 400, "ok");
        }
        Ok(ParsedRequest::Request { method, path }) => (method, path),
    };
    let (method, path) = request;
    if path == "/healthz" {
        // Monitoring is exempt: /healthz never consumes or hits the budget.
        state.refund_rate(peer_ip);
        rate = AppState::exempt_rate_info();
    }
    let resp = http::route(&state, host, Some(&handshake), &method, &path, rate);
    let status = resp.status;
    let head = method == "HEAD";
    if write_response(
        &mut tls_stream,
        &resp,
        host,
        rate,
        if head { "HEAD" } else { "GET" },
    )
    .await
    .is_err()
    {
        return ConnLog::new(&endpoint, status, "ok");
    }
    ConnLog::new(&endpoint, status, "ok")
}

struct ResponseError;
impl ResponseError {
    fn bad_request() -> Response {
        let body = serde_json::to_vec(&api::ErrorJson {
            code: "bad_request".into(),
            message: "malformed HTTP request".into(),
        })
        .unwrap_or_default();
        Response {
            status: 400,
            content_type: "application/json; charset=utf-8",
            body,
            extra_headers: Vec::new(),
        }
    }
}

async fn write_response(
    tls_stream: &mut tokio_openssl::SslStream<TapStream>,
    resp: &Response,
    host: &Host,
    rate: RateInfo,
    method: &str,
) -> Result<()> {
    let request_id = new_request_id();
    let bytes = http::response_bytes(resp, host, rate, &request_id, method == "HEAD");
    tokio::time::timeout(Duration::from_secs(2), async {
        tls_stream.write_all(&bytes).await?;
        tls_stream.flush().await?;
        tls_stream.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("write timeout"))?
    .map_err(|e| anyhow::anyhow!(e))?;
    Ok(())
}
