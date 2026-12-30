//! `--redact`: reports to share outside the team. Host names, IP addresses,
//! file paths and user names are replaced with stable pseudonyms (an
//! HMAC-SHA256 of the value under a key: random per run, or `--redact-key`
//! for the same pseudonyms across runs), the machine id is dropped, and
//! everything else stays: statuses, checks, versions, groups, counts.
//!
//! Strings are rewritten token by token: URLs, `user@host`, `host:port`,
//! `[v6]:port`, paths, IP literals, dotted names that look like hosts, and
//! any word this run knows is a host or user name (the targets it probed,
//! the machine's own hostname, the current user). Loopback addresses and
//! `localhost` say nothing about the network and stay.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

use aws_lc_rs::hmac;
use serde_json::Value;

use crate::report::{Evidence, Finding, Item};

/// The environment variable that can carry `--redact-key`.
pub const KEY_ENV: &str = "PQ_DOCTOR_REDACT_KEY";

pub struct Redactor {
    key: hmac::Key,
    /// Words that are host names here (lower-case): probed targets, this
    /// machine's name, the hosts the run contacted.
    hosts: Mutex<BTreeSet<String>>,
    /// Kubernetes `namespace/name` pairs seen in row labels.
    pairs: Mutex<BTreeSet<(String, String)>>,
    /// The current user's name, and other user names to hide.
    users: Mutex<BTreeSet<String>>,
    /// Cloud account, project, subscription, resource group and resource
    /// names (lower-case), hidden wherever they appear as a word or as a
    /// `:`- or `/`-separated part of one (an ARN, a resource id).
    names: Mutex<BTreeSet<String>>,
}

/// Public top-level domains and internal suffixes: a dotted word ending in
/// one of these is a host name. Others count only when they have three or
/// more labels (`Node.js` and `nginx.conf` stay).
const SUFFIXES: &[&str] = &[
    "com",
    "net",
    "org",
    "io",
    "dev",
    "app",
    "ai",
    "co",
    "uk",
    "de",
    "fr",
    "nl",
    "eu",
    "us",
    "ca",
    "au",
    "jp",
    "cn",
    "in",
    "br",
    "ru",
    "ch",
    "se",
    "no",
    "fi",
    "dk",
    "es",
    "it",
    "pl",
    "be",
    "at",
    "gr",
    "ie",
    "pt",
    "cz",
    "gov",
    "edu",
    "mil",
    "int",
    "info",
    "biz",
    "cloud",
    "tech",
    "xyz",
    "me",
    "tv",
    "local",
    "lan",
    "internal",
    "intranet",
    "corp",
    "home",
    "localdomain",
    "svc",
    "cluster",
    "test",
    "example",
    "invalid",
    "arpa",
    "onion",
    "aws",
    "azure",
    "gcp",
];

impl Redactor {
    /// A redactor keyed by `key`, or by 32 random bytes when there is none.
    pub fn new(key: Option<&str>) -> Redactor {
        let key = match key {
            Some(k) => hmac::Key::new(hmac::HMAC_SHA256, k.as_bytes()),
            None => {
                let mut b = [0u8; 32];
                aws_lc_rs::rand::fill(&mut b).expect("system random");
                hmac::Key::new(hmac::HMAC_SHA256, &b)
            }
        };
        let r = Redactor {
            key,
            hosts: Mutex::new(BTreeSet::new()),
            pairs: Mutex::new(BTreeSet::new()),
            users: Mutex::new(BTreeSet::new()),
            names: Mutex::new(BTreeSet::new()),
        };
        for var in ["USER", "LOGNAME", "USERNAME", "SUDO_USER"] {
            if let Ok(u) = std::env::var(var) {
                r.learn_user(&u);
            }
        }
        if let Some(h) = crate::identity::hostname() {
            r.learn_host(&h);
        }
        r
    }

    /// `kind-` and 8 hex digits of the HMAC: the same value always gives
    /// the same pseudonym under one key.
    pub fn pseudonym(&self, kind: &str, value: &str) -> String {
        let tag = hmac::sign(&self.key, format!("{kind}\0{value}").as_bytes());
        let hex: String = tag.as_ref()[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{kind}-{hex}")
    }

    pub fn learn_host(&self, h: &str) {
        let h = h.trim().trim_matches(['[', ']']).trim_end_matches('.');
        if h.len() >= 2
            && (is_name(h) || h.parse::<IpAddr>().is_ok())
            && !crate::net::is_loopback_name(h)
        {
            if let Ok(mut s) = self.hosts.lock() {
                s.insert(h.to_ascii_lowercase());
                // `db.shop.svc` is also called `db` inside its namespace.
                if let Some(first) = h.split('.').next().filter(|f| f.len() >= 3) {
                    if h.ends_with(".svc") || h.contains(".svc.") {
                        s.insert(first.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    fn learn_user(&self, u: &str) {
        let u = u.trim();
        // Short names ("me", "pi") would hit ordinary words.
        if u.len() >= 3 && u != "root" {
            if let Ok(mut s) = self.users.lock() {
                s.insert(u.to_ascii_lowercase());
            }
        }
    }

    /// A cloud name to hide (`cloud`): an account id, a resource's name.
    pub fn learn_name(&self, n: &str) {
        let n = n.trim();
        // Short names would hit ordinary words.
        if n.len() >= 3 {
            if let Ok(mut s) = self.names.lock() {
                s.insert(n.to_ascii_lowercase());
            }
        }
    }

    /// Learn the account/project/subscription and resource names from a
    /// cloud analysis so every command that redacts cloud evidence hides them.
    pub fn learn_cloud_names(&self, account: Option<&str>, names: &BTreeSet<String>) {
        if let Some(a) = account {
            self.learn_name(a);
        }
        for n in names {
            self.learn_name(n);
        }
    }

    fn is_name(&self, w: &str) -> bool {
        self.names
            .lock()
            .map(|s| !s.is_empty() && s.contains(&w.to_ascii_lowercase()))
            .unwrap_or(false)
    }

    /// A word that is, or has `:`/`/`-separated parts that are, known cloud
    /// names: those parts replaced, the rest rewritten as usual.
    fn known_names(&self, t: &str) -> Option<String> {
        if self.is_name(t) {
            return Some(self.pseudonym("name", &t.to_ascii_lowercase()));
        }
        if !t.contains([':', '/']) {
            return None;
        }
        let parts: Vec<&str> = t.split_inclusive([':', '/']).collect();
        let core = |p: &str| p.trim_end_matches([':', '/']).to_string();
        if !parts.iter().any(|p| self.is_name(&core(p))) {
            return None;
        }
        Some(
            parts
                .iter()
                .map(|p| {
                    let c = core(p);
                    let sep = &p[c.len()..];
                    let c = if self.is_name(&c) {
                        self.pseudonym("name", &c.to_ascii_lowercase())
                    } else if c.is_empty() {
                        c
                    } else {
                        self.host_port(&c)
                    };
                    format!("{c}{sep}")
                })
                .collect(),
        )
    }

    fn is_host(&self, w: &str) -> bool {
        self.hosts
            .lock()
            .map(|s| s.contains(&w.to_ascii_lowercase()))
            .unwrap_or(false)
    }

    fn is_user(&self, w: &str) -> bool {
        self.users
            .lock()
            .map(|s| s.contains(&w.to_ascii_lowercase()))
            .unwrap_or(false)
    }

    fn learn_dn(&self, dn: &str) {
        for part in dn.split(',') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim().eq_ignore_ascii_case("CN") {
                    let v = v.trim();
                    if !v.contains(' ') {
                        self.learn_host(v);
                    }
                }
            } else if !part.contains(' ') && !part.contains('=') {
                self.learn_host(part);
            }
        }
    }

    fn learn_cert_names(&self, c: &crate::cert::CertInfo) {
        self.learn_dn(&c.subject);
        self.learn_dn(&c.issuer);
        for n in &c.sans {
            if let Some((u, h)) = n.split_once('@') {
                self.learn_user(u);
                self.learn_host(h);
            } else {
                self.learn_host(n);
            }
        }
    }

    fn learn_identifier_tokens(&self, text: &str) {
        for raw in text.split(|c: char| c.is_whitespace() || "()<>{},;\"'`|=*!?".contains(c)) {
            let t = raw.trim_end_matches(['.', '!', '?']);
            if (t.len() == 12 && t.bytes().all(|b| b.is_ascii_digit())) || is_uuid(t) {
                self.learn_name(t);
            } else if t.starts_with("arn:")
                || t.starts_with("projects/")
                || t.contains("/subscriptions/")
            {
                self.learn_name(t);
                if let Some(last) = t.rsplit(['/', ':']).next() {
                    if last.len() >= 3 && last != t {
                        self.learn_name(last);
                    }
                }
            }
        }
    }

    fn learn_cloud_finding(&self, f: &Finding) {
        if !(f.check.starts_with("aws-")
            || f.check.starts_with("gcp-")
            || f.check.starts_with("azure-"))
        {
            return;
        }
        const PREFIXES: &[&str] = &[
            "KMS key ",
            "Cloud KMS key ",
            "S3 bucket ",
            "Cloud Storage bucket ",
            "RDS instance ",
            "Cloud SQL instance ",
            "EFS file system ",
            "Compute Engine disk ",
            "EBS volume ",
            "Storage account ",
            "Managed disk ",
            "Key Vault key ",
            "Application Gateway ",
            "Front Door endpoint ",
            "Front Door domain ",
            "API Gateway domain ",
            "CloudFront ",
            "API Gateway ",
        ];
        for prefix in PREFIXES {
            if let Some(rest) = f.layer.strip_prefix(prefix) {
                if let Some(name) = rest.split_whitespace().next() {
                    self.learn_name(name);
                }
            }
        }
        for text in [Some(f.layer.as_str()), Some(f.detail.as_str())]
            .into_iter()
            .flatten()
            .chain(f.fix.as_ref().map(|x| x.summary.as_str()))
            .chain(
                f.fix
                    .as_ref()
                    .into_iter()
                    .flat_map(|x| x.steps.iter().map(|s| s.text.as_str())),
            )
        {
            for marker in [
                "resource group ",
                "resourceGroup ",
                "project ",
                "subscription ",
            ] {
                if let Some((_, rest)) = text.split_once(marker) {
                    let name = rest
                        .trim_start_matches([':', ' ', '(', '"', '\''])
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_end_matches([')', ',', '.', ';']);
                    if !name.is_empty() && name.len() >= 3 {
                        self.learn_name(name);
                    }
                }
            }
            self.learn_identifier_tokens(text);
        }
        for i in &f.items {
            self.learn_identifier_tokens(&i.name);
            self.learn_identifier_tokens(&i.detail);
        }
    }

    /// Learn the names in rows before rewriting any of them, so a host seen
    /// in one row is hidden in every other.
    pub fn learn(&self, findings: &[Finding]) {
        for f in findings {
            if let Some(ep) = f.evidence.as_ref().and_then(|e| e.endpoint.as_deref()) {
                if let Some((h, _)) = split_host_port(ep) {
                    self.learn_host(h);
                }
            }
            let words: Vec<&str> = f.layer.split_whitespace().collect();
            // "tls db.internal:443", "svc shop/db:5432", "ingress shop/web host".
            if words.len() >= 2 {
                if let Some((h, _)) = split_host_port(words[1]) {
                    if !h.contains('/') {
                        self.learn_host(h);
                    }
                }
                if matches!(words[0], "svc" | "ingress") {
                    let pair = words[1].split(':').next().unwrap_or("");
                    if let Some((ns, name)) = pair.split_once('/') {
                        if let Ok(mut p) = self.pairs.lock() {
                            p.insert((ns.to_string(), name.to_string()));
                        }
                    }
                    if let Some(h) = words.get(2) {
                        self.learn_host(h);
                    }
                }
            }
            for i in &f.items {
                if let Some((u, _)) = i.name.split_once('@') {
                    self.learn_user(u);
                }
            }
            if let Some(e) = &f.evidence {
                if let Some(c) = &e.cert {
                    self.learn_cert_names(c);
                }
                for c in &e.chain {
                    self.learn_cert_names(&c.info);
                }
                if let Some(c) = &e.cloud_cert {
                    self.learn_host(&c.domain);
                    for s in &c.sans {
                        self.learn_host(s);
                    }
                    if let Some(i) = &c.issuer {
                        self.learn_dn(i);
                    }
                }
                if let Some(c) = &e.crl {
                    self.learn_dn(&c.issuer);
                }
            }
            self.learn_cloud_finding(f);
        }
    }

    /// Rewrite free text.
    pub fn text(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut word = String::new();
        let mut prev = String::new();
        for c in s.chars() {
            if is_delim(c) {
                if !word.is_empty() {
                    let w = self.word(&word, &prev);
                    out.push_str(&w);
                    prev = std::mem::take(&mut word);
                }
                out.push(c);
            } else {
                word.push(c);
            }
        }
        if !word.is_empty() {
            out.push_str(&self.word(&word, &prev));
        }
        out
    }

    /// One whitespace- or punctuation-delimited word. `prev` is the word
    /// before it (for `svc ns/name`).
    fn word(&self, w: &str, prev: &str) -> String {
        // Sentence punctuation stays outside.
        let core = w.trim_end_matches(['.', ':', '!', '?']);
        let tail = &w[core.len()..];
        if core.is_empty() {
            return w.to_string();
        }
        format!("{}{tail}", self.token(core, prev))
    }

    fn token(&self, t: &str, prev: &str) -> String {
        // URLs: scheme://[user@]host[:port][/path]
        if let Some((scheme, rest)) = t.split_once("://") {
            if !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            {
                let (auth, path) = match rest.find('/') {
                    Some(i) => (&rest[..i], &rest[i..]),
                    None => (rest, ""),
                };
                let auth = self.authority(auth);
                let path = if path.len() > 1 {
                    format!("/{}", self.pseudonym("path", path))
                } else {
                    path.to_string()
                };
                return format!("{scheme}://{auth}{path}");
            }
        }
        // Paths: /x, ~/x, ~user, ./x, ../x, C:\x, \\server\share.
        if is_path(t) {
            return self.pseudonym("path", t);
        }
        // Cloud names, alone or inside an ARN or resource id.
        if let Some(r) = self.known_names(t) {
            return r;
        }
        // Kubernetes namespace/name, after "svc" or "ingress", or seen there.
        if let Some(r) = self.k8s_pair(t, prev) {
            return r;
        }
        // Image references and similar: registry.example.com/team/app:tag.
        if t.contains('/') && !t.starts_with('/') {
            let parts: Vec<&str> = t.split('/').collect();
            let first = parts[0];
            if split_host_port(first).is_some_and(|(h, _)| self.hostish(h)) || self.hostish(first) {
                let mut out = vec![self.host_port(first)];
                out.extend(parts[1..].iter().map(|p| self.token(p, "")));
                return out.join("/");
            }
            return parts
                .iter()
                .map(|p| self.token(p, ""))
                .collect::<Vec<_>>()
                .join("/");
        }
        if t.contains('@') && !t.starts_with('@') {
            return self.authority(t);
        }
        self.host_port(t)
    }

    fn k8s_pair(&self, t: &str, prev: &str) -> Option<String> {
        let (pair, port) = match t.rsplit_once(':') {
            Some((p, port)) if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() => {
                (p, Some(port))
            }
            _ => (t, None),
        };
        let (ns, name) = pair.split_once('/')?;
        if ns.is_empty() || name.is_empty() || name.contains('/') {
            return None;
        }
        let known = self
            .pairs
            .lock()
            .map(|p| p.contains(&(ns.to_string(), name.to_string())))
            .unwrap_or(false);
        if !(known || matches!(prev, "svc" | "ingress")) {
            return None;
        }
        let mut out = format!(
            "{}/{}",
            self.pseudonym("ns", ns),
            self.pseudonym("name", name)
        );
        if let Some(p) = port {
            out.push(':');
            out.push_str(p);
        }
        Some(out)
    }

    /// `[user[:pass]@]host[:port]`.
    fn authority(&self, a: &str) -> String {
        match a.rsplit_once('@') {
            Some((user, host)) => {
                let user = user.split(':').next().unwrap_or(user);
                let u = if user.is_empty() {
                    String::new()
                } else {
                    self.pseudonym("user", user)
                };
                let h = if host.is_empty() {
                    String::new()
                } else if split_host_port(host).is_some() || self.hostish(host) {
                    self.host_port(host)
                } else {
                    self.pseudonym("host", &host.to_ascii_lowercase())
                };
                format!("{u}@{h}")
            }
            None => self.host_port(a),
        }
    }

    /// A word that is a host, an IP, `host:port` or `[v6]:port`; anything
    /// else unchanged.
    fn host_port(&self, t: &str) -> String {
        if let Some((h, port)) = split_host_port(t) {
            if h.is_empty() {
                return t.to_string();
            }
            let bracketed = t.starts_with('[');
            let host = if self.hostish(h)
                || !h.bytes().all(|b| b.is_ascii_digit()) && h.len() >= 2 && is_name(h)
            {
                self.host(h)
            } else {
                return t.to_string();
            };
            return if bracketed {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
        }
        let bare = t.trim_matches(['[', ']']);
        if self.hostish(bare) {
            return self.host(bare);
        }
        if self.is_user(t) {
            return self.pseudonym("user", &t.to_ascii_lowercase());
        }
        t.to_string()
    }

    /// Is `h` an IP literal, a known host, or a dotted name that looks
    /// like one?
    fn hostish(&self, h: &str) -> bool {
        if h.parse::<IpAddr>().is_ok() {
            return true;
        }
        if self.is_host(h) {
            return true;
        }
        looks_like_domain(h)
    }

    /// The pseudonym of a host or IP (loopback stays).
    fn host(&self, h: &str) -> String {
        if crate::net::is_loopback_name(h) {
            return h.to_string();
        }
        match h.parse::<IpAddr>() {
            Ok(ip) if ip.is_loopback() || ip.is_unspecified() => h.to_string(),
            Ok(_) => self.pseudonym("ip", h),
            Err(_) => self.pseudonym("host", h.to_ascii_lowercase().trim_end_matches('.')),
        }
    }

    fn items(&self, items: &mut [Item]) {
        for i in items {
            i.name = self.text(&i.name);
            i.detail = self.text(&i.detail);
        }
    }

    fn evidence(&self, e: &mut Evidence) {
        if let Some(ep) = &e.endpoint {
            e.endpoint = Some(self.text(ep));
        }
        if let Some(c) = &mut e.cert {
            c.subject = self.text(&c.subject);
            c.issuer = self.text(&c.issuer);
            c.sans = c.sans.iter().map(|n| self.text(n)).collect();
            c.crl_urls = c.crl_urls.iter().map(|n| self.text(n)).collect();
            c.ocsp_urls = c.ocsp_urls.iter().map(|n| self.text(n)).collect();
            c.ca_issuer_urls = c.ca_issuer_urls.iter().map(|n| self.text(n)).collect();
            // A fingerprint finds the certificate (and its names) in CT logs.
            c.sha256 = self.pseudonym("cert", &c.sha256);
        }
        for c in &mut e.chain {
            c.info.subject = self.text(&c.info.subject);
            c.info.issuer = self.text(&c.info.issuer);
            c.info.sans = c.info.sans.iter().map(|n| self.text(n)).collect();
            c.info.crl_urls = c.info.crl_urls.iter().map(|n| self.text(n)).collect();
            c.info.ocsp_urls = c.info.ocsp_urls.iter().map(|n| self.text(n)).collect();
            c.info.ca_issuer_urls = c.info.ca_issuer_urls.iter().map(|n| self.text(n)).collect();
            c.info.sha256 = self.pseudonym("cert", &c.info.sha256);
        }
        for issue in &mut e.chain_issues {
            *issue = self.text(issue);
        }
        if let Some(c) = &mut e.crl {
            c.issuer = self.text(&c.issuer);
            c.sha256 = self.pseudonym("crl", &c.sha256);
        }
        if let Some(j) = &mut e.jwk {
            if let Some(kid) = &j.kid {
                let rewritten = self.text(kid);
                j.kid = Some(if rewritten == *kid {
                    self.pseudonym("kid", kid)
                } else {
                    rewritten
                });
            }
        }
        if let Some(c) = &mut e.cloud_cert {
            c.id = self.text(&c.id);
            c.domain = self.text(&c.domain);
            c.sans = c.sans.iter().map(|n| self.text(n)).collect();
            c.issuer = c.issuer.as_ref().map(|i| self.text(i));
            c.sha256 = c.sha256.as_ref().map(|h| self.pseudonym("cert", h));
        }
    }

    /// Rewrite rows in place: label (so ids come from the redacted label),
    /// detail, items, evidence, the fix's text and `connections`.
    pub fn findings(&self, findings: &mut [Finding]) {
        self.learn(findings);
        for f in findings.iter_mut() {
            // `docker`: "container · layer", or the container alone.
            f.layer = match f.layer.split_once(" · ") {
                Some((c, rest)) => {
                    format!("{} · {}", self.pseudonym("container", c), self.text(rest))
                }
                None if f.check == "docker" => self.pseudonym("container", &f.layer),
                None => self.text(&f.layer),
            };
            f.detail = self.text(&f.detail);
            if let Some(d) = &mut f.row_detail {
                *d = self.text(d);
            }
            if let Some(d) = &mut f.failure_text {
                *d = self.text(d);
            }
            self.items(&mut f.items);
            if let Some(e) = &mut f.evidence {
                self.evidence(e);
            }
            if let Some(fix) = &mut f.fix {
                fix.summary = self.text(&fix.summary);
                for s in &mut fix.steps {
                    s.text = self.text(&s.text);
                    if let Some(c) = &s.code {
                        s.code = Some(self.text(c));
                    }
                }
                if let Some(v) = &fix.verify {
                    fix.verify = Some(self.text(v));
                }
            }
            for c in &mut f.connections {
                self.json(c);
            }
        }
    }

    /// Every string in a JSON value (keys stay).
    pub fn json(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.text(s),
            Value::Array(a) => a.iter_mut().for_each(|x| self.json(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.json(x)),
            _ => {}
        }
    }

    /// An asset name and the hostname of the machine behind it, as
    /// pseudonyms: the asset is the host's pseudonym when it is the
    /// hostname, an `asset-` pseudonym otherwise. `merge` uses it for every
    /// report it reads, so the fleet's names match a single report's.
    pub fn asset(&self, asset: &str, hostname: &str) -> (String, String) {
        let a = if asset == hostname {
            self.host(hostname)
        } else {
            self.pseudonym("asset", asset)
        };
        (a, self.host(hostname))
    }

    /// The report's own fields: asset, hostname (pseudonyms), machine id
    /// (dropped), contacted hosts, the command's summary.
    pub fn report(&self, r: &mut crate::report::Report) {
        let id = &mut r.identity;
        (id.asset, id.hostname) = self.asset(&id.asset, &id.hostname);
        id.machine_id = None;
        for c in &mut r.contacted {
            c.host = self.host(&c.host);
        }
        if let Some(s) = &mut r.summary {
            self.json(s);
        }
        if let Some(g) = &mut r.gate {
            for u in &mut g.unreachable {
                u.target = self.text(&u.target);
                u.detail = self.text(&u.detail);
            }
        }
    }
}

/// Word boundaries for [`Redactor::text`]. Not `.`, `:`, `/`, `@`, `[`,
/// `]`, `-`, `_`, `~` or `\`, which are part of names, paths and addresses.
fn is_delim(c: char) -> bool {
    c.is_whitespace() || "()<>{},;\"'`=|*!?".contains(c)
}

fn is_path(t: &str) -> bool {
    (t.starts_with('/') && t.len() > 1 && !t[1..].starts_with('/'))
        || t.starts_with("~/")
        || (t.starts_with('~')
            && t.len() > 1
            && t[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with("\\\\")
        || (t.len() > 2
            && t.as_bytes()[1] == b':'
            && t.as_bytes()[0].is_ascii_alphabetic()
            && matches!(t.as_bytes()[2], b'\\' | b'/'))
        || is_relative_path(t)
}

fn is_uuid(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn is_relative_path(t: &str) -> bool {
    if t.is_empty()
        || t.starts_with('/')
        || t.starts_with('~')
        || t.contains("://")
        || t.contains(' ')
    {
        return false;
    }
    let parts: Vec<&str> = t.split('/').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let last = parts[parts.len() - 1];
    let last = match last.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => last,
    };
    let has_ext = last.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (2..=16).contains(&ext.len())
            && ext.chars().any(|c| c.is_ascii_alphabetic())
            && ext.chars().all(|c| c.is_ascii_alphanumeric())
    });
    let known_dir = matches!(
        parts[0],
        "." | ".."
            | "src"
            | "certs"
            | "config"
            | "deploy"
            | "scripts"
            | "docs"
            | "etc"
            | "home"
            | "users"
            | "tmp"
            | "var"
            | "opt"
            | "usr"
            | "app"
            | "lib"
    );
    has_ext || known_dir || t.starts_with("./") || t.starts_with("../")
}

/// Letters, digits, `-`, `_` and `.`: could be a host name.
fn is_name(h: &str) -> bool {
    !h.is_empty()
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && h.chars().any(|c| c.is_ascii_alphabetic())
}

/// `shop.example.com`, `db.internal`, `a.b.c`: a dotted name whose last
/// label is a known suffix, or that has three or more labels with letters
/// at the end. Versions (`3.0.13`, `go1.24`) and file names
/// (`libssl.so.3`, `nginx.conf`) aren't.
fn looks_like_domain(h: &str) -> bool {
    let h = h.trim_end_matches('.');
    if !is_name(h) || !h.contains('.') || h.starts_with('.') || h.contains("..") {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let last = labels[labels.len() - 1].to_ascii_lowercase();
    if !last.chars().all(|c| c.is_ascii_alphabetic()) || last.len() < 2 {
        return false;
    }
    if labels
        .iter()
        .any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-'))
    {
        return false;
    }
    SUFFIXES.contains(&last.as_str())
        || labels.len() >= 3
            && !matches!(
                last.as_str(),
                "so" | "conf"
                    | "json"
                    | "yaml"
                    | "yml"
                    | "toml"
                    | "txt"
                    | "log"
                    | "pem"
                    | "crt"
                    | "key"
                    | "py"
                    | "rb"
                    | "js"
                    | "php"
                    | "sh"
                    | "gz"
                    | "tar"
                    | "zip"
                    | "deb"
                    | "rpm"
                    | "apk"
                    | "html"
            )
}

/// `host:port`, `[v6]:port` → (host, port). `None` without a numeric port.
pub fn split_host_port(t: &str) -> Option<(&str, &str)> {
    if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some((h, port));
    }
    // A bare IPv6 address has several colons and no port.
    if t.matches(':').count() != 1 {
        return None;
    }
    let (h, port) = t.rsplit_once(':')?;
    (!port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()))
        .then_some((h, port))
}

static ACTIVE: OnceLock<Redactor> = OnceLock::new();

/// Turn redaction on for this run.
pub fn install(r: Redactor) {
    let _ = ACTIVE.set(r);
}

/// The run's redactor, when `--redact` is on.
pub fn active() -> Option<&'static Redactor> {
    ACTIVE.get()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Evidence, Status};

    fn r() -> Redactor {
        Redactor::new(Some("test key"))
    }

    #[test]
    fn tokens() {
        let r = r();
        let t = |s: &str| r.text(s);
        assert_eq!(
            t("tls db.internal:443"),
            format!("tls {}:443", r.host("db.internal"))
        );
        assert!(t("connecting to 10.0.0.5:5432 failed").starts_with("connecting to ip-"));
        assert!(t("[2001:db8::1]:443").starts_with("[ip-"));
        assert!(t("2001:db8::1").starts_with("ip-"));
        assert_eq!(
            t("127.0.0.1:443 and localhost:22 and [::1]:8443"),
            "127.0.0.1:443 and localhost:22 and [::1]:8443"
        );
        assert!(t("/etc/nginx/sites-enabled/shop.conf").starts_with("path-"));
        assert!(t("SSH keys (~/.ssh)").starts_with("SSH keys (path-"));
        let u = t("https://admin:pw@grafana.corp.example.com:3000/d/abc?x=1");
        assert!(
            u.starts_with("https://user-")
                && !u.contains("grafana")
                && !u.contains("admin")
                && !u.contains("pw"),
            "{u}"
        );
        assert!(t("ssh://me@build.internal").contains("@host-"));
        // Versions, libraries, groups, products and checks stay.
        for keep in [
            "OpenSSL 3.0.13 30 Jan 2024",
            "libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3",
            "X25519MLKEM768 negotiated, TLS 1.3",
            "Node.js outbound",
            "built with go1.24: X25519MLKEM768 by default (inferred)",
            "libssl.so.3 and nginx.conf",
            "Chrome 120.0.6099.0",
            "e.g. update",
            "maybe-tls:oracle",
        ] {
            assert_eq!(t(keep), keep);
        }
        // Stable under one key, different under another.
        let a = Redactor::new(Some("k1"));
        let b = Redactor::new(Some("k1"));
        let c = Redactor::new(Some("k2"));
        assert_eq!(a.text("shop.example.com"), b.text("shop.example.com"));
        assert_ne!(a.text("shop.example.com"), c.text("shop.example.com"));
        // Case doesn't make a new pseudonym.
        assert_eq!(a.text("Shop.Example.com"), a.text("shop.example.com"));
    }

    #[test]
    fn cloud_names_and_certificates() {
        let r = r();
        for n in ["123456789012", "shop-alb", "shop-rg", "shop-prod-4821"] {
            r.learn_name(n);
        }
        r.learn_name("ab");
        let t = r.text("ALB shop-alb:443 TLS policy, arn:aws:acm:eu-west-1:123456789012:certificate/abc, project shop-prod-4821, resource group shop-rg)");
        for leak in ["123456789012", "shop-alb", "shop-rg", "shop-prod-4821"] {
            assert!(!t.contains(leak), "{leak} in {t}");
        }
        assert!(t.contains("arn:aws:acm:eu-west-1:name-"), "{t}");
        // Too short to learn: ordinary words stay.
        assert_eq!(r.text("ab cd"), "ab cd");
        let mut f =
            vec![
                Finding::new("ACM certificate shop.example.com", Status::Info, "RSA-2048")
                    .with_evidence(Evidence {
                        protocol: "x509".into(),
                        cloud_cert: Some(crate::cloud::CloudCert {
                            provider: "aws-acm".into(),
                            id: "arn:aws:acm:eu-west-1:123456789012:certificate/abc".into(),
                            domain: "shop.example.com".into(),
                            sans: vec!["www.shop.example.com".into()],
                            issuer: Some("CN=Amazon RSA 2048 M02".into()),
                            sha256: Some("ab".repeat(32)),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
            ];
        r.findings(&mut f);
        let all = serde_json::to_string(&f).unwrap();
        for leak in ["shop.example.com", "123456789012", &"ab".repeat(32)] {
            assert!(!all.contains(leak), "{leak} in {all}");
        }
    }

    #[test]
    fn redacts_chain_certificates_and_issues() {
        let r = r();
        let info = crate::cert::CertInfo {
            subject: "CN=shop.internal".into(),
            issuer: "CN=ca.shop.internal".into(),
            key_algorithm: "EC".into(),
            key_size: Some(256),
            curve: Some("P-256".into()),
            signature_algorithm: "ecdsa-with-SHA256".into(),
            eku: Vec::new(),
            sans: Vec::new(),
            key_usage: Vec::new(),
            is_ca: None,
            path_len: None,
            ski: None,
            aki: None,
            policies: Vec::new(),
            crl_urls: Vec::new(),
            ocsp_urls: Vec::new(),
            ca_issuer_urls: Vec::new(),
            not_before_unix: 0,
            not_after_unix: 1_900_000_000,
            sha256: "ab".repeat(32),
            pq: false,
        };
        let chain = crate::cert::ChainReport {
            chain: vec![crate::cert::ChainCert {
                info,
                ca: false,
                self_signed: false,
                issuer_name_matches: Some(true),
                signature_verified: Some(true),
                expired: false,
                not_yet_valid: false,
            }],
            chain_valid: Some(true),
            chain_issues: vec!["leaf certificate for shop.internal expired".into()],
            hostname_matches: Some(false),
        };
        let mut fs = vec![Finding::new(
            "tls shop.internal:443",
            Status::NotPq,
            "tls shop.internal:443: chain issue for shop.internal",
        )
        .with_evidence(
            Evidence {
                protocol: "tls".into(),
                ..Default::default()
            }
            .with_chain(chain),
        )];
        r.findings(&mut fs);
        let all = serde_json::to_string(&fs).unwrap();
        for leak in ["shop.internal", "ca.shop.internal", &"ab".repeat(32)] {
            assert!(!all.contains(leak), "{leak} in {all}");
        }
        assert!(fs[0].evidence.as_ref().unwrap().chain_issues[0].contains("leaf certificate"));
    }

    #[test]
    fn known_names_and_kubernetes_labels() {
        let r = r();
        let mut f = vec![
            Finding::new(
                "svc shop/db:5432",
                Status::NotPq,
                "db.shop.svc:5432: classical",
            )
            .with_evidence(Evidence {
                protocol: "tls".into(),
                endpoint: Some("db.shop.svc:5432".into()),
                ..Default::default()
            }),
            Finding::new("tls web01:443", Status::Pq, "web01 answered"),
            Finding::new("note", Status::Info, "skipped shop/db:80 and web01"),
        ];
        r.findings(&mut f);
        let all = serde_json::to_string(&f).unwrap();
        for leak in ["shop", "web01", "db.shop.svc"] {
            assert!(!all.contains(leak), "{leak} in {all}");
        }
        assert!(f[0].layer.starts_with("svc ns-"), "{}", f[0].layer);
        assert!(f[0].layer.ends_with(":5432"));
    }
    #[test]
    fn redacts_relative_and_forward_slash_windows_paths() {
        let r = r();
        let t = |s: &str| r.text(s);
        for p in [
            "certs/server.pem",
            "src/app.php:12",
            "C:/Users/alice/secret.txt",
            "deploy/nginx.conf",
        ] {
            let out = t(p);
            assert!(out.starts_with("path-"), "{p} -> {out}");
        }
        // Version strings and non-path tokens stay.
        assert_eq!(
            t("libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3"),
            "libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3"
        );
        assert_eq!(t("TLS/SSH"), "TLS/SSH");
    }

    #[test]
    fn redacts_cloud_findings_and_single_label_cert_names_and_jwk_kid() {
        let r = r();
        let info = crate::cert::CertInfo {
            subject: "CN=web01".into(),
            issuer: "CN=ca".into(),
            key_algorithm: "RSA".into(),
            key_size: Some(2048),
            curve: None,
            signature_algorithm: "sha256WithRSAEncryption".into(),
            eku: Vec::new(),
            sans: vec!["web01".into(), "db.internal".into()],
            key_usage: Vec::new(),
            is_ca: None,
            path_len: None,
            ski: None,
            aki: None,
            policies: Vec::new(),
            crl_urls: Vec::new(),
            ocsp_urls: Vec::new(),
            ca_issuer_urls: Vec::new(),
            not_before_unix: 0,
            not_after_unix: 1_900_000_000,
            sha256: "cd".repeat(32),
            pq: false,
        };
        let mut fs = vec![
            Finding::new(
                "S3 bucket secret-bucket encryption",
                Status::NotPq,
                "S3 bucket secret-bucket: KMS key arn:aws:kms:eu-west-1:123456789012:key/abcd-1234; resource group secret-rg; subscription 11111111-2222-3333-4444-555555555555",
            )
            .with_check("aws-s3-encryption"),
            Finding::new("certificate CN=web01", Status::NotPq, "cert web01")
                .with_check("x509-cert")
                .with_evidence(Evidence {
                    protocol: "x509".into(),
                    cert: Some(info),
                    ..Default::default()
                }),
            Finding::new("jwk RSA-2048", Status::NotPq, "jwk key")
                .with_check("jwk-key")
                .with_evidence(Evidence {
                    protocol: "jwk".into(),
                    jwk: Some(crate::report::JwkInfo {
                        kty: "RSA".into(),
                        kid: Some("tenant.example.com/prod-key".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
        ];
        r.findings(&mut fs);
        let all = serde_json::to_string(&fs).unwrap();
        for leak in [
            "secret-bucket",
            "123456789012",
            "abcd-1234",
            "secret-rg",
            "11111111-2222-3333-4444-555555555555",
            "web01",
            "tenant.example.com/prod-key",
        ] {
            assert!(!all.contains(leak), "{leak} in {all}");
        }
    }
}
