use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use openssl::sha::sha256;
use openssl::x509::X509;
use serde::{Deserialize, Serialize};

use crate::api::{
    CaKeyType, CertificateStatus, EndpointState, ProbeResultJson, ReadyCheck, ReadyJson, RootEntry,
    RootsJson, StatusJson, VersionJson,
};
use crate::config::Config;
use crate::shared;
use crate::tls::{self, TlsState};

/// Measured one full pq-doctor profile run (102 connections). Three runs are
/// 306 connections, so allow 360 per window.
pub const PROFILE_RUN_CONNECTIONS: u32 = 102;
pub const RATE_LIMIT: u32 = 360;
pub const RATE_WINDOW_SECS: u64 = 60;
pub const MAX_RATE_KEYS: usize = 4096;
pub const MAX_CONCURRENT_PER_SOURCE: u32 = 32;
pub const MAX_CONNECTIONS: usize = 2000;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointCounters {
    pub completed: u64,
    pub failed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Counters {
    pub endpoints: BTreeMap<String, EndpointCounters>,
    pub offered_hybrid: u64,
    pub offered_mldsa: u64,
    pub last_flush: Option<String>,
}

impl Counters {
    pub fn record_handshake(&mut self, endpoint: &str, ok: bool) {
        let e = self.endpoints.entry(endpoint.to_string()).or_default();
        if ok {
            e.completed += 1;
        } else {
            e.failed += 1;
        }
    }
    pub fn record_hello(&mut self, offered_hybrid: bool, offered_mldsa: bool) {
        if offered_hybrid {
            self.offered_hybrid += 1;
        }
        if offered_mldsa {
            self.offered_mldsa += 1;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SelfProbeEntry {
    ok: bool,
    #[serde(default)]
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SelfProbeFile {
    #[serde(default)]
    last_probe: Option<String>,
    #[serde(default)]
    results: BTreeMap<String, SelfProbeEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateKey {
    V4(Ipv4Addr),
    V6(u64),
}

impl RateKey {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => RateKey::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    RateKey::V4(v4)
                } else {
                    let o = v6.octets();
                    let mut prefix = [0u8; 8];
                    prefix.copy_from_slice(&o[..8]);
                    RateKey::V6(u64::from_be_bytes(prefix))
                }
            }
        }
    }
}

struct RateBucket {
    start: Instant,
    last_seen: Instant,
    count: u32,
}

impl RateBucket {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            last_seen: now,
            count: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RateInfo {
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
    pub limited: bool,
}

#[derive(Default)]
pub struct Metrics {
    pub handshakes: BTreeMap<(String, String), u64>,
    pub latency_buckets: BTreeMap<String, [u64; 10]>,
    pub latency_count: BTreeMap<String, u64>,
    pub latency_sum: BTreeMap<String, f64>,
}

pub const LATENCY_BUCKETS: [f64; 9] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0];

pub struct AppState {
    pub cfg: Arc<Config>,
    pub tls: RwLock<Arc<TlsState>>,
    pub reload_error: Mutex<Option<String>>,
    pub roots: RwLock<Vec<RootEntry>>,
    pub counters: Mutex<Counters>,
    rate: Mutex<HashMap<RateKey, RateBucket>>,
    active_sources: Mutex<HashMap<RateKey, u32>>,
    pub metrics: Mutex<Metrics>,
    pub open_connections: AtomicU64,
}

impl AppState {
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        let cfg = Arc::new(cfg);
        let tls = tls::load_tls(&cfg)?;
        let roots = load_roots(&cfg.roots_dir)?;
        let counters = load_counters(&cfg.counters_file).unwrap_or_default();
        Ok(Arc::new(Self {
            cfg,
            tls: RwLock::new(Arc::new(tls)),
            reload_error: Mutex::new(None),
            roots: RwLock::new(roots),
            counters: Mutex::new(counters),
            rate: Mutex::new(HashMap::new()),
            active_sources: Mutex::new(HashMap::new()),
            metrics: Mutex::new(Metrics::default()),
            open_connections: AtomicU64::new(0),
        }))
    }

    pub fn tls(&self) -> Arc<TlsState> {
        self.tls.read().unwrap().clone()
    }

    pub fn exempt_rate_info() -> RateInfo {
        RateInfo {
            limit: RATE_LIMIT,
            remaining: RATE_LIMIT,
            reset_secs: 0,
            limited: false,
        }
    }

    pub fn rate_limit(&self, ip: IpAddr) -> RateInfo {
        if ip.is_loopback() {
            return Self::exempt_rate_info();
        }
        let now = Instant::now();
        let key = RateKey::from_ip(ip);
        let mut map = self.rate.lock().unwrap();
        // Hard cap: evict the least recently seen source first. A spread of
        // sources can never grow the map beyond MAX_RATE_KEYS, even inside a
        // single 60 s window.
        while map.len() >= MAX_RATE_KEYS && !map.contains_key(&key) {
            if let Some(oldest) = map.iter().min_by_key(|(_, b)| b.last_seen).map(|(k, _)| *k) {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        let bucket = map.entry(key).or_insert_with(|| RateBucket::new(now));
        let elapsed = now.duration_since(bucket.start);
        if elapsed >= Duration::from_secs(RATE_WINDOW_SECS) {
            bucket.start = now;
            bucket.count = 0;
        }
        bucket.last_seen = now;
        bucket.count = bucket.count.saturating_add(1);
        let elapsed = now.duration_since(bucket.start).as_secs_f64();
        let reset_secs = (RATE_WINDOW_SECS as f64 - elapsed).ceil().max(1.0) as u64;
        let limited = bucket.count > RATE_LIMIT;
        let remaining = RATE_LIMIT.saturating_sub(bucket.count.min(RATE_LIMIT));
        RateInfo {
            limit: RATE_LIMIT,
            remaining,
            reset_secs,
            limited,
        }
    }

    /// /healthz does not consume the budget: give back the slot charged at accept.
    pub fn refund_rate(&self, ip: IpAddr) {
        if ip.is_loopback() {
            return;
        }
        let key = RateKey::from_ip(ip);
        let mut map = self.rate.lock().unwrap();
        if let Some(b) = map.get_mut(&key) {
            if b.count > 0 {
                b.count -= 1;
            }
        }
    }

    /// Per-source concurrent connection cap (IPv4 /32, IPv6 /64).
    pub fn try_acquire_source(&self, ip: IpAddr) -> Option<RateKey> {
        let key = RateKey::from_ip(ip);
        let mut map = self.active_sources.lock().unwrap();
        let count = map.entry(key).or_insert(0);
        if *count >= MAX_CONCURRENT_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(key)
    }

    pub fn release_source(&self, key: RateKey) {
        let mut map = self.active_sources.lock().unwrap();
        if let Some(c) = map.get_mut(&key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&key);
            }
        }
    }

    pub fn record_handshake(&self, endpoint: &str, outcome: &str, duration: Duration) {
        {
            let mut m = self.metrics.lock().unwrap();
            *m.handshakes
                .entry((endpoint.to_string(), outcome.to_string()))
                .or_insert(0) += 1;
            let buckets = m
                .latency_buckets
                .entry(endpoint.to_string())
                .or_insert([0; 10]);
            let secs = duration.as_secs_f64();
            let mut idx = LATENCY_BUCKETS.len();
            for (i, le) in LATENCY_BUCKETS.iter().enumerate() {
                if secs <= *le {
                    idx = i;
                    break;
                }
            }
            for b in buckets.iter_mut().skip(idx) {
                *b += 1;
            }
            *m.latency_count.entry(endpoint.to_string()).or_insert(0) += 1;
            *m.latency_sum.entry(endpoint.to_string()).or_insert(0.0) += secs;
        }
    }

    pub fn record_counters(
        &self,
        endpoint: &str,
        ok: bool,
        offered_hybrid: bool,
        offered_mldsa: bool,
    ) {
        let mut c = self.counters.lock().unwrap();
        c.record_handshake(endpoint, ok);
        c.record_hello(offered_hybrid, offered_mldsa);
    }

    pub fn flush_counters(&self) -> Result<()> {
        let mut c = self.counters.lock().unwrap().clone();
        c.last_flush = Some(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
        write_counters(&self.cfg.counters_file, &c)?;
        // keep last_flush in memory too
        self.counters.lock().unwrap().last_flush = c.last_flush;
        Ok(())
    }

    pub fn counters_writable(&self) -> Result<()> {
        let path = &self.cfg.counters_file;
        // Probe a sibling temp file so a readiness check never replaces the
        // real counters file.
        let tmp = path.with_extension("json.readycheck.tmp");
        std::fs::write(&tmp, b"{}\n").with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::remove_file(&tmp).with_context(|| format!("removing {}", tmp.display()))?;
        Ok(())
    }

    pub fn ready(&self) -> ReadyJson {
        let tls = self.tls();
        let mut checks = Vec::new();

        let mut cert_ok = true;
        let mut min_days = i64::MAX;
        let mut failing = Vec::new();
        for host in &shared::shared().hostnames {
            match tls.by_id.get(&host.id) {
                Some(e) => {
                    min_days = min_days.min(e.chain_min_days_remaining);
                    if e.chain_min_days_remaining <= 7 {
                        cert_ok = false;
                        failing.push(format!(
                            "{} expires in {} days",
                            host.id, e.chain_min_days_remaining
                        ));
                    }
                }
                None => {
                    cert_ok = false;
                    failing.push(format!("{} not loaded", host.id));
                }
            }
        }
        if let Some(err) = self.reload_error.lock().unwrap().clone() {
            cert_ok = false;
            failing.push(format!("last reload failed: {err}"));
        }
        let cert_detail = if cert_ok {
            format!(
                "{} certificate chains loaded; minimum {} days remaining",
                tls.by_id.len(),
                min_days.max(0)
            )
        } else {
            failing.join("; ")
        };
        checks.push(ReadyCheck {
            name: "certificates".into(),
            ok: cert_ok,
            detail: cert_detail,
        });

        let mut public_key_ok = true;
        let mut public_key_failing = Vec::new();
        for host in shared::shared()
            .hostnames
            .iter()
            .filter(|h| h.certificate == "public")
        {
            match tls.by_id.get(&host.id) {
                Some(t) if t.leaf_key_bits >= 384 => {}
                Some(t) => {
                    public_key_ok = false;
                    public_key_failing.push(format!(
                        "{} public leaf key is {} bits (minimum 384)",
                        host.id, t.leaf_key_bits
                    ));
                }
                None => {
                    public_key_ok = false;
                    public_key_failing.push(format!("{} public leaf not loaded", host.id));
                }
            }
        }
        checks.push(ReadyCheck {
            name: "public_leaf_key".into(),
            ok: public_key_ok,
            detail: if public_key_ok {
                "all public leaf keys are at least 384 bits".into()
            } else {
                public_key_failing.join("; ")
            },
        });

        let tls_ok = tls::openssl_version_ok();
        let (maj, min, patch) = tls::openssl_version_number();
        checks.push(ReadyCheck {
            name: "tls_library".into(),
            ok: tls_ok,
            detail: format!(
                "{} (required: 3.5.0 or newer; found {}.{}.{})",
                tls::openssl_version_string(),
                maj,
                min,
                patch
            ),
        });

        let (counters_ok, counters_detail) = match self.counters_writable() {
            Ok(()) => (true, "counters store is writable".to_string()),
            Err(_) => (false, "counters store is not writable".to_string()),
        };
        checks.push(ReadyCheck {
            name: "counters".into(),
            ok: counters_ok,
            detail: counters_detail,
        });

        let ready = checks.iter().all(|c| c.ok);
        ReadyJson { ready, checks }
    }

    pub fn version(&self) -> VersionJson {
        VersionJson {
            service: crate::api::SERVICE.to_string(),
            version: env!("PQ_LAB_VERSION").to_string(),
            commit: env!("PQ_LAB_COMMIT").to_string(),
            build_time: env!("PQ_LAB_BUILD_TIME").to_string(),
            tls_library: "OpenSSL".to_string(),
            tls_library_version: tls::openssl_version_text(),
            tls_library_full: tls::openssl_version_string(),
            tag: {
                let t = env!("PQ_LAB_TAG");
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            },
            os: os_pretty_name(),
            arch: std::env::consts::ARCH.to_string(),
        }
    }

    pub fn roots_json(&self) -> RootsJson {
        let table: serde_json::Value = serde_json::from_str(shared::CA_KEY_TYPES_JSON)
            .unwrap_or_else(|_| serde_json::json!({}));
        let mut key_types = Vec::new();
        for role in ["roots", "intermediates", "leaves"] {
            let singular = match role {
                "roots" => "root",
                "intermediates" => "intermediate",
                _ => "leaf",
            };
            if let Some(items) = table.get(role).and_then(serde_json::Value::as_array) {
                for item in items {
                    key_types.push(CaKeyType {
                        role: singular.to_string(),
                        name: item
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        key_type: item
                            .get("key_type")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        chain: item
                            .get("chain")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string),
                    });
                }
            }
        }
        RootsJson {
            sha256_over: "DER-encoded certificate (not the PEM text)".into(),
            reproduce: "openssl x509 -in <file>.pem -outform DER | openssl dgst -sha256 -r".into(),
            key_types,
            roots: self.roots.read().unwrap().clone(),
        }
    }

    pub fn status(&self) -> StatusJson {
        let probe: SelfProbeFile = std::fs::read_to_string(&self.cfg.status_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let shared = shared::shared();
        let endpoints = shared
            .hostnames
            .iter()
            .map(|h| {
                let state = match probe.results.get(&h.id) {
                    Some(p) => ProbeResultJson {
                        ok: Some(p.ok),
                        detail: p.detail.clone(),
                    },
                    None => ProbeResultJson {
                        ok: None,
                        detail: "no self-probe result yet".into(),
                    },
                };
                EndpointState {
                    endpoint: h.id.clone(),
                    hostname: h.hostname.clone(),
                    purpose: h.purpose.clone(),
                    checks: h.checks.clone(),
                    state,
                }
            })
            .collect();
        let tls = self.tls();
        let certificates = shared
            .hostnames
            .iter()
            .filter_map(|h| {
                tls.by_id.get(&h.id).map(|t| CertificateStatus {
                    endpoint: h.id.clone(),
                    hostname: h.hostname.clone(),
                    certificate: h.certificate.clone(),
                    not_after: t.leaf_not_after.clone(),
                    days_remaining: t.leaf_days_remaining,
                    fingerprints: t.fingerprints.clone(),
                })
            })
            .collect();
        StatusJson {
            service: crate::api::SERVICE.to_string(),
            time: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            last_self_probe: probe.last_probe,
            endpoints,
            certificates,
        }
    }

    pub fn prometheus(&self) -> String {
        let mut out = String::new();
        let m = self.metrics.lock().unwrap();
        out.push_str("# HELP pq_lab_handshakes_total TLS handshakes by endpoint and outcome.\n");
        out.push_str("# TYPE pq_lab_handshakes_total counter\n");
        for ((endpoint, outcome), count) in &m.handshakes {
            out.push_str(&format!(
                "pq_lab_handshakes_total{{endpoint=\"{}\",outcome=\"{}\"}} {}\n",
                escape_label(endpoint),
                escape_label(outcome),
                count
            ));
        }
        out.push_str("# HELP pq_lab_handshake_duration_seconds TLS handshake duration.\n");
        out.push_str("# TYPE pq_lab_handshake_duration_seconds histogram\n");
        for (endpoint, buckets) in &m.latency_buckets {
            for (i, le) in LATENCY_BUCKETS.iter().enumerate() {
                out.push_str(&format!(
                    "pq_lab_handshake_duration_seconds_bucket{{endpoint=\"{}\",le=\"{}\"}} {}\n",
                    escape_label(endpoint),
                    le,
                    buckets[i]
                ));
            }
            out.push_str(&format!(
                "pq_lab_handshake_duration_seconds_bucket{{endpoint=\"{}\",le=\"+Inf\"}} {}\n",
                escape_label(endpoint),
                buckets[9]
            ));
            out.push_str(&format!(
                "pq_lab_handshake_duration_seconds_sum{{endpoint=\"{}\"}} {}\n",
                escape_label(endpoint),
                m.latency_sum.get(endpoint).copied().unwrap_or(0.0)
            ));
            out.push_str(&format!(
                "pq_lab_handshake_duration_seconds_count{{endpoint=\"{}\"}} {}\n",
                escape_label(endpoint),
                m.latency_count.get(endpoint).copied().unwrap_or(0)
            ));
        }
        out.push_str("# HELP pq_lab_open_connections Current open connections.\n");
        out.push_str("# TYPE pq_lab_open_connections gauge\n");
        out.push_str(&format!(
            "pq_lab_open_connections {}\n",
            self.open_connections.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP pq_lab_certificate_days_remaining Days until leaf certificate expiry.\n",
        );
        out.push_str("# TYPE pq_lab_certificate_days_remaining gauge\n");
        let tls = self.tls();
        for host in &shared::shared().hostnames {
            if let Some(t) = tls.by_id.get(&host.id) {
                out.push_str(&format!(
                    "pq_lab_certificate_days_remaining{{endpoint=\"{}\"}} {}\n",
                    escape_label(&host.id),
                    t.leaf_days_remaining
                ));
            }
        }
        out
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn os_pretty_name() -> String {
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                return v.trim_matches('"').to_string();
            }
        }
    }
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn load_roots(dir: &Path) -> Result<Vec<RootEntry>> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading roots_dir {}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "pem"))
        .collect();
    entries.sort();
    if entries.is_empty() {
        anyhow::bail!(
            "roots_dir holds no .pem root certificates: {}",
            dir.display()
        );
    }
    let mut roots = Vec::new();
    for path in entries {
        let pem = std::fs::read_to_string(&path)
            .with_context(|| format!("reading root {}", path.display()))?;
        let cert = X509::from_pem(pem.as_bytes())
            .with_context(|| format!("parsing root {}", path.display()))?;
        let der = cert.to_der()?;
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let file = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let key_type = cert
            .public_key()
            .map(|k| tls::key_type_label(&k))
            .unwrap_or_else(|_| "unknown".to_string());
        roots.push(RootEntry {
            name,
            file,
            sha256: tls::der_to_hex(&sha256(&der)),
            key_type,
            pem,
        });
    }
    Ok(roots)
}

fn load_counters(path: &Path) -> Result<Counters> {
    let text = std::fs::read_to_string(path)?;
    let c: Counters = serde_json::from_str(&text)?;
    Ok(c)
}

fn write_counters(path: &Path, counters: &Counters) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(counters)?;
    std::fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming counters file to {}", path.display()))?;
    Ok(())
}

pub fn new_request_id() -> String {
    let mut buf = [0u8; 16];
    if openssl::rand::rand_bytes(&mut buf).is_ok() {
        return tls::der_to_hex(&buf);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:032x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn ip6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn test_state() -> AppState {
        AppState {
            cfg: Arc::new(crate::config::Config {
                listen: "127.0.0.1:0".into(),
                metrics_listen: "127.0.0.1:0".into(),
                base_domain: "lab.postquantumindex.org".into(),
                public_cert: "x".into(),
                public_key: "x".into(),
                mldsa44_cert: "x".into(),
                mldsa44_key: "x".into(),
                mldsa65_cert: "x".into(),
                mldsa65_key: "x".into(),
                mldsa87_cert: "x".into(),
                mldsa87_key: "x".into(),
                mixed_cert: "x".into(),
                mixed_key: "x".into(),
                roots_dir: "x".into(),
                status_file: "x".into(),
                counters_file: "x".into(),
            }),
            tls: RwLock::new(Arc::new(TlsState {
                by_id: HashMap::new(),
                stamp: Vec::new(),
            })),
            reload_error: Mutex::new(None),
            roots: RwLock::new(Vec::new()),
            counters: Mutex::new(Counters::default()),
            rate: Mutex::new(HashMap::new()),
            active_sources: Mutex::new(HashMap::new()),
            metrics: Mutex::new(Metrics::default()),
            open_connections: AtomicU64::new(0),
        }
    }

    #[test]
    fn rate_limit_has_room_for_three_profile_runs() {
        const { assert!(RATE_LIMIT >= PROFILE_RUN_CONNECTIONS * 3) };
    }

    #[test]
    fn ipv6_is_keyed_by_64() {
        let a = ip6("2001:db8:1:2::1");
        let b = ip6("2001:db8:1:2:ffff:ffff:ffff:ffff");
        let c = ip6("2001:db8:1:3::1");
        assert_eq!(RateKey::from_ip(a), RateKey::from_ip(b));
        assert_ne!(RateKey::from_ip(a), RateKey::from_ip(c));
        let st = test_state();
        for _ in 0..RATE_LIMIT {
            let info = st.rate_limit(a);
            assert!(!info.limited);
        }
        let info = st.rate_limit(b);
        assert!(info.limited, "same IPv6 /64 shares the bucket");
        let info = st.rate_limit(c);
        assert!(!info.limited, "another IPv6 /64 has its own bucket");
    }

    #[test]
    fn ipv4_limit_and_retry_after() {
        let st = test_state();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..RATE_LIMIT {
            let info = st.rate_limit(ip);
            assert!(!info.limited);
        }
        let info = st.rate_limit(ip);
        assert!(info.limited);
        assert_eq!(info.remaining, 0);
        assert!(info.reset_secs >= 1 && info.reset_secs <= RATE_WINDOW_SECS);
    }

    #[test]
    fn healthz_refund_does_not_consume_budget() {
        let st = test_state();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        for _ in 0..RATE_LIMIT {
            let _ = st.rate_limit(ip);
        }
        // A charged connection then refunded for /healthz leaves the count at 360.
        let info = st.rate_limit(ip);
        assert!(info.limited);
        st.refund_rate(ip);
        let info = st.rate_limit(ip);
        assert!(info.limited, "next non-healthz connection is still limited");
        st.refund_rate(ip);
    }

    #[test]
    fn loopback_is_exempt() {
        let st = test_state();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        for _ in 0..(RATE_LIMIT * 2) {
            let info = st.rate_limit(ip);
            assert!(!info.limited);
            assert_eq!(info.remaining, RATE_LIMIT);
        }
        assert!(st.rate.lock().unwrap().is_empty());
    }

    #[test]
    fn bucket_map_has_a_hard_cap_and_evicts_oldest() {
        let st = test_state();
        let first: IpAddr = "198.51.100.1".parse().unwrap();
        let _ = st.rate_limit(first);
        for i in 2..=(MAX_RATE_KEYS as u32 + 100) {
            let addr = IpAddr::V4(Ipv4Addr::from(0x0a000000u32 + i));
            let _ = st.rate_limit(addr);
        }
        let map = st.rate.lock().unwrap();
        assert_eq!(map.len(), MAX_RATE_KEYS);
        assert!(
            !map.contains_key(&RateKey::from_ip(first)),
            "oldest entry evicted"
        );
    }

    #[test]
    fn per_source_concurrency_cap() {
        let st = test_state();
        let a = ip6("2001:db8:9:9::1");
        let b = ip6("2001:db8:9:9::2");
        let c = ip6("2001:db8:9:10::1");
        let mut keys = Vec::new();
        for _ in 0..MAX_CONCURRENT_PER_SOURCE {
            keys.push(st.try_acquire_source(a).expect("under cap"));
        }
        assert!(st.try_acquire_source(b).is_none(), "same /64 shares cap");
        assert!(
            st.try_acquire_source(c).is_some(),
            "another /64 is separate"
        );
        st.release_source(keys.pop().unwrap());
        assert!(st.try_acquire_source(a).is_some());
    }
}
