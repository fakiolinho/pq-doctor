//! `--format html`: one self-contained HTML file per run.
//!
//! The report is rendered from the JSON form of the report (the same value
//! `--json` prints), so fields other commands add (a `section` per finding,
//! a top-level `summary`) show up without changes here.
//!
//! Self-contained and private: the stylesheet (compiled ahead of time with
//! Tailwind CSS v4, see scripts/build_report_css.sh) and a small script are
//! inlined, and a Content-Security-Policy with their hashes forbids anything
//! else, so opening the report makes no network requests. Everything from
//! the data (server names, SNI, banners, app manifest values) goes through
//! [`escape`]; no raw HTML from data.

use std::fmt::Write as _;

use serde_json::Value;

use crate::report::{glossary_link, Coverage, Status, GLOSSARY_URL};

/// The compiled stylesheet. Regenerate with scripts/build_report_css.sh.
const CSS: &str = include_str!("../assets/report/report.css");

/// Theme toggle, filters, search, copy buttons, local time and print. The
/// page works without it: the controls it drives start `hidden`.
const SCRIPT: &str = r#"(function(){var d=document,h=d.documentElement,K='pq-doctor-theme';
try{var t=localStorage.getItem(K);if(t==='dark'||t==='light')h.classList.add(t)}catch(e){}
function isDark(){return h.classList.contains('dark')||(!h.classList.contains('light')&&matchMedia('(prefers-color-scheme: dark)').matches)}
d.addEventListener('DOMContentLoaded',function(){
d.querySelectorAll('[data-js]').forEach(function(e){e.hidden=false});
var tb=d.getElementById('theme');
if(tb)tb.addEventListener('click',function(){var n=isDark()?'light':'dark';h.classList.remove('light','dark');h.classList.add(n);try{localStorage.setItem(K,n)}catch(e){}});
var on=new Set(),q='',rows=d.querySelectorAll('[data-row]'),groups=d.querySelectorAll('[data-group]'),count=d.getElementById('count'),empty=d.getElementById('empty'),input=d.getElementById('q');
function apply(){var n=0,total=0;
rows.forEach(function(r){var ok=(!on.size||on.has(r.dataset.status))&&(!q||r.dataset.search.indexOf(q)>=0);r.hidden=!ok;if(r.dataset.row==='finding'){total++;if(ok)n++}});
groups.forEach(function(g){g.hidden=!g.querySelector('[data-row]:not([hidden])')});
if(count)count.textContent=(on.size||q)?n+' of '+total+' rows':total+(total===1?' row':' rows');
if(empty)empty.hidden=n>0}
d.querySelectorAll('[data-chip][aria-pressed="true"]').forEach(function(c){on.add(c.dataset.chip)});
d.querySelectorAll('[data-chip]').forEach(function(c){c.addEventListener('click',function(){var s=c.dataset.chip;if(on.has(s))on.delete(s);else on.add(s);c.setAttribute('aria-pressed',on.has(s)?'true':'false');apply()})});
var all=d.getElementById('allrows');
if(all)all.addEventListener('click',function(){on.clear();d.querySelectorAll('[data-chip]').forEach(function(c){c.setAttribute('aria-pressed','false')});all.hidden=true;apply()});
d.querySelectorAll('[data-goto]').forEach(function(b){b.addEventListener('click',function(){if(!input)return;input.value=b.dataset.goto;q=input.value.toLowerCase();apply();var bar=d.getElementById('bar');if(bar)bar.scrollIntoView({behavior:'smooth'})})});
if(input)input.addEventListener('input',function(){q=input.value.trim().toLowerCase();apply()});
var aon=new Set(),aqv='',arows=d.querySelectorAll('[data-asset]'),aq=d.getElementById('aq'),ae=d.getElementById('aempty');
function aapply(){var n=0;arows.forEach(function(r){var ok=(!aon.size||aon.has(r.dataset.worst))&&(!aqv||r.dataset.asset.indexOf(aqv)>=0);r.hidden=!ok;if(ok)n++});if(ae)ae.hidden=n>0}
d.querySelectorAll('[data-achip]').forEach(function(c){c.addEventListener('click',function(){var s=c.dataset.achip;if(aon.has(s))aon.delete(s);else aon.add(s);c.setAttribute('aria-pressed',aon.has(s)?'true':'false');aapply()})});
if(aq)aq.addEventListener('input',function(){aqv=aq.value.trim().toLowerCase();aapply()});
var ex=d.getElementById('expand');
if(ex)ex.addEventListener('click',function(){var o=ex.getAttribute('aria-pressed')!=='true';d.querySelectorAll('[data-row] details').forEach(function(x){x.open=o});ex.setAttribute('aria-pressed',o?'true':'false');ex.textContent=o?'Collapse all':'Expand all'});
d.querySelectorAll('[data-copy]').forEach(function(b){b.addEventListener('click',function(){var c=b.parentNode.querySelector('code');if(!c)return;var txt=c.textContent;
function done(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy'},1500)}
function old(){var r=d.createRange();r.selectNodeContents(c);var s=getSelection();s.removeAllRanges();s.addRange(r);try{d.execCommand('copy');done()}catch(e){}}
if(navigator.clipboard)navigator.clipboard.writeText(txt).then(done,old);else old()})});
d.querySelectorAll('time[data-local]').forEach(function(t){var x=new Date(t.getAttribute('datetime'));if(!isNaN(x))t.textContent=x.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})});
function dl(name,type,text){var a=d.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:type}));a.download=name;d.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},1000)}
function data(){var e=d.getElementById('pq-data');try{return e?JSON.parse(e.textContent):null}catch(x){return null}}
function base(r){var t=new Date((r&&r.generated_at_unix||0)*1000);var s=isNaN(t)?'':t.toISOString().slice(0,10);return 'pq-doctor-'+((r&&r.scope)||'report')+(s?'-'+s:'')}
function cell(v){v=v==null?'':String(v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'}
d.querySelectorAll('[data-export]').forEach(function(b){b.addEventListener('click',function(){var k=b.dataset.export;if(k==='pdf'){d.querySelectorAll('details').forEach(function(x){x.open=true});print();return}
var r=data();if(!r)return;if(k==='json'){dl(base(r)+'.json','application/json',JSON.stringify(r,null,2)+'\n');return}
var rows=[['id','section','layer','status','detail','check','fix']];(r.findings||[]).forEach(function(f){var s=f.section;if(s&&typeof s==='object')s=s.title||s.name||s.label||'';rows.push([f.id||'',s||'',f.layer,f.status,f.detail,f.check,f.fix&&f.fix.summary||''])});
if(k==='md'){var m=function(v){return String(v==null?'':v).replace(/\\/g,'\\\\').replace(/\|/g,'\\|').replace(/[\r\n]+/g,' ')};var c=r.coverage||{},n=r.counts,a=r.asset||r.host,o=['# pq-doctor report','','Scope: '+m(r.scope)+'  '];if(a)o.push('Asset: '+m(a)+'  ');if(c.total){var ce='Coverage: '+m(c.pq)+' of '+m(c.total)+' judged rows PQ ready ('+m(c.percent)+'%)';if(n&&n.unknown)ce+='; '+m(n.unknown)+' row'+(n.unknown===1?'':'s')+' could not be tested';if(n&&n.info)ce+='; '+m(n.info)+' info row'+(n.info===1?'':'s')+' not judged';o.push(ce+'  ')}if(n)o.push('Rows: '+n.not_pq+' not PQ ready, '+n.partial+' partly ready, '+n.unknown+' unknown, '+n.pq+' PQ ready, '+n.info+' info');o.push('','| '+rows[0].slice(1).join(' | ')+' |','|'+' --- |'.repeat(6));var L={pq:'PQ ready',partial:'partly ready',not_pq:'not PQ ready'};rows.slice(1).forEach(function(x){x=x.slice(1);x[2]=L[x[2]]||x[2];o.push('| '+x.map(m).join(' | ')+' |')});dl(base(r)+'.md','text/markdown',o.join('\n')+'\n');return}
dl(base(r)+'.csv','text/csv',rows.map(function(x){return x.map(cell).join(',')}).join('\r\n')+'\r\n')})});
(function(){var b=d.getElementById('bar');if(!b)return;var set=function(){d.documentElement.style.setProperty('--bar',b.offsetHeight+'px')};set();if(window.ResizeObserver)new ResizeObserver(set).observe(b);addEventListener('resize',set)})();
var shut=[];
addEventListener('beforeprint',function(){shut=[];d.querySelectorAll('details').forEach(function(x){if(!x.open){shut.push(x);x.open=true}})});
addEventListener('afterprint',function(){shut.forEach(function(x){x.open=false})});
apply()})})();"#;

/// What the page says about the run, beside the report itself.
pub struct Meta {
    /// The command line, e.g. `pq-doctor scan --online --format html -o r.html`.
    pub command: String,
    /// This machine's name, for runs that audit it (scan, heal).
    pub host: Option<String>,
    /// The notes printed under the table: what pq-doctor contacted, caveats.
    pub footer: String,
    /// `heal`: put the fix plan first.
    pub heal: bool,
    /// `merge`: the fleet's grouping.
    pub fleet: Option<FleetMeta>,
}

/// How a fleet report (`merge`) is grouped.
pub struct FleetMeta {
    /// `--group-by` as given: `asset`, `os`, `scope`, `label:<key>`.
    pub group_by: String,
    /// The group of each finding, in the report's order.
    pub groups: Vec<String>,
}

/// HTML-escape text for element content and double- or single-quoted
/// attribute values. Control characters other than tab and newline are
/// dropped: they have no business in a report and some are invalid in HTML.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\t' | '\n' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// `sha256-<base64>` of a string, as a CSP source.
fn csp_hash(s: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
    format!("'sha256-{}'", base64(d.as_ref()))
}

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The policy for the page: nothing but the embedded style and script.
fn csp(style: &str, script: &str) -> String {
    format!(
        "default-src 'none'; style-src {}; script-src {}; img-src data:; base-uri 'none'; form-action 'none'",
        csp_hash(style),
        csp_hash(script)
    )
}

const STATUSES: [Status; 5] = [
    Status::NotPq,
    Status::Partial,
    Status::Unknown,
    Status::Pq,
    Status::Info,
];

fn parse_status(v: &Value) -> Option<Status> {
    serde_json::from_value(v.clone()).ok()
}

fn key(s: Status) -> &'static str {
    match s {
        Status::Pq => "pq",
        Status::Partial => "partial",
        Status::NotPq => "not_pq",
        Status::Unknown => "unknown",
        Status::Info => "info",
    }
}

/// The badge: a coloured pill with a dot and the terminal's status label.
fn badge(s: Status) -> String {
    let (pill, dot) = match s {
        Status::Pq => (
            "bg-pq/10 text-pq-ink ring-pq/25 dark:bg-pq/15 dark:text-pq-glow dark:ring-pq/35",
            "bg-pq",
        ),
        Status::Partial => (
            "bg-partial/15 text-partial-ink ring-partial/35 dark:bg-partial/15 dark:text-partial-glow dark:ring-partial/35",
            "bg-partial",
        ),
        Status::NotPq => (
            "bg-notpq/10 text-notpq-ink ring-notpq/25 dark:bg-notpq/15 dark:text-notpq-glow dark:ring-notpq/40",
            "bg-notpq",
        ),
        Status::Unknown => (
            "bg-unknown/10 text-unknown-ink ring-unknown/25 dark:bg-unknown/15 dark:text-unknown-glow dark:ring-unknown/35",
            "bg-unknown",
        ),
        Status::Info => (
            "bg-info/10 text-info-ink ring-info/25 dark:bg-info/15 dark:text-info-glow dark:ring-info/35",
            "bg-info",
        ),
    };
    format!(
        "<span class=\"inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset {pill}\"><span class=\"size-1.5 shrink-0 rounded-full {dot}\" aria-hidden=\"true\"></span>{}</span>",
        s.word()
    )
}

fn text_class(s: Status) -> &'static str {
    match s {
        Status::Pq => "text-pq-ink dark:text-pq-glow",
        Status::Partial => "text-partial-ink dark:text-partial-glow",
        Status::NotPq => "text-notpq-ink dark:text-notpq-glow",
        Status::Unknown => "text-unknown-ink dark:text-unknown-glow",
        Status::Info => "text-info-ink dark:text-info-glow",
    }
}

fn bg_class(s: Status) -> &'static str {
    match s {
        Status::Pq => "bg-pq",
        Status::Partial => "bg-partial",
        Status::NotPq => "bg-notpq",
        Status::Unknown => "bg-unknown",
        Status::Info => "bg-info",
    }
}

fn str_at<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// A finding, read leniently from its JSON form.
struct Row<'a> {
    v: &'a Value,
    layer: &'a str,
    /// What the row is called on the page: the layer, or in a fleet report
    /// not grouped by asset, "asset · layer".
    title: String,
    /// The asset a fleet report's row is about.
    asset: &'a str,
    status: Status,
    detail: String,
    check: &'a str,
    section: String,
    fix: Option<&'a Value>,
    /// Index into the fix plan (1-based), if the row has a fix.
    fix_no: Option<usize>,
}

impl<'a> Row<'a> {
    fn new(v: &'a Value) -> Row<'a> {
        let check = str_at(v, "check");
        let section = match v.get("section") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            Some(Value::Object(o)) => ["title", "name", "label", "id"]
                .iter()
                .find_map(|k| o.get(*k).and_then(Value::as_str))
                .map(str::to_string)
                .unwrap_or_else(|| section_for(check).to_string()),
            _ => section_for(check).to_string(),
        };
        Row {
            v,
            layer: str_at(v, "layer"),
            title: str_at(v, "layer").to_string(),
            asset: str_at(v, "asset"),
            status: v
                .get("status")
                .and_then(parse_status)
                .unwrap_or(Status::Unknown),
            detail: display_detail(v),
            check,
            section,
            fix: v.get("fix").filter(|f| f.is_object()),
            fix_no: None,
        }
    }

    /// How the verdict was reached, when the report says or the detail
    /// shows it: "inferred" (from versions), "tested" (a handshake) or
    /// "observed" (in a capture).
    fn basis(&self, scope: &str) -> Option<String> {
        for k in ["basis", "strength", "confidence"] {
            if let Some(s) = self.v.get(k).and_then(Value::as_str) {
                return Some(s.to_string());
            }
        }
        if self.detail.contains("(inferred)") {
            Some("inferred".into())
        } else if self.v.get("evidence").is_some_and(Value::is_object) {
            Some(
                if scope == "pcap" {
                    "observed"
                } else {
                    "tested"
                }
                .into(),
            )
        } else {
            None
        }
    }
}

/// A heading for a finding, derived from its check, for reports whose rows
/// don't carry a `section`.
/// Keep the raw OS error in JSON `detail`; HTML shows the concise row text.
fn display_detail(v: &Value) -> String {
    let detail = str_at(v, "detail");
    let lower = detail.to_ascii_lowercase();
    if lower.contains("resolving")
        || lower.contains("failed to lookup")
        || lower.contains("nodename nor servname")
    {
        let host = detail
            .find("resolving ")
            .map(|i| {
                let rest = &detail[i + "resolving ".len()..];
                let end = rest.find(": ").unwrap_or(rest.len());
                rest[..end].trim().to_string()
            })
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| str_at(v, "layer").to_string());
        return format!("DNS lookup failed for {host}");
    }
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("no connection could be made")
    {
        let endpoint = detail
            .find("connecting to ")
            .map(|i| {
                let rest = &detail[i + "connecting to ".len()..];
                let end = rest.find(": ").unwrap_or(rest.len());
                rest[..end].trim().to_string()
            })
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| str_at(v, "layer").to_string());
        return format!("connection refused on {endpoint}");
    }
    detail.to_string()
}

fn section_for(check: &str) -> &'static str {
    let c = check;
    if c.starts_with("outbound-") || c.starts_with("versions-") || matches!(c, "java" | "go-cli") {
        "Outbound runtimes"
    } else if matches!(
        c,
        "system-openssl" | "homebrew-openssl" | "crypto-policy" | "schannel" | "macos-tls"
    ) {
        "TLS libraries and policy"
    } else if matches!(c, "nginx" | "apache" | "https-local" | "tls" | "ingress") {
        "Web servers and TLS endpoints"
    } else if c.starts_with("ssh") {
        "SSH"
    } else if c.starts_with("maybe-tls")
        || matches!(
            c,
            "postgres"
                | "mysql"
                | "mssql"
                | "oracle"
                | "cockroachdb"
                | "yugabytedb"
                | "nats"
                | "redis"
                | "smtp"
                | "rdp"
        )
    {
        "Databases and services"
    } else if c == "services" {
        "Listening services"
    } else if matches!(
        c,
        "cloudflared" | "tailscale" | "vpn" | "ike" | "strongswan" | "libreswan" | "wireguard"
    ) {
        "Tunnels and VPNs"
    } else if c == "browser" {
        "Browsers"
    } else if c.starts_with("asterisk") || c.starts_with("freeswitch") || c.starts_with("kamailio")
    {
        "Telephony"
    } else if matches!(c, "docker" | "docker-hint" | "inside-outside") {
        "Containers and outside view"
    } else if c == "pcap" {
        "Connections in the capture"
    } else if c == "app" {
        "TLS stacks in the app"
    } else {
        "Other checks"
    }
}

fn scope_title(scope: &str) -> &str {
    match scope {
        "host" => "Host audit",
        "probe" => "Endpoint probe",
        "signatures" => "Live signatures",
        "keys" => "Key inventory",
        "blockchain" => "Blockchain signatures",
        "k8s" => "Kubernetes cluster",
        "docker" => "Docker containers",
        "pcap" => "Packet capture",
        "app" => "Mobile app",
        "heal" => "Fix plan",
        "logs" => "Access logs",
        "fleet" => "Fleet",
        other => other,
    }
}

/// "2026-12-06 14:03 UTC" and its ISO form, from Unix seconds.
fn utc(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    (
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02} UTC"),
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z"),
    )
}

/// The command line as typed, with the program as `pq-doctor`.
pub fn command_line() -> String {
    let mut parts = vec!["pq-doctor".to_string()];
    for a in std::env::args().skip(1) {
        if a.is_empty() || a.contains(|c: char| c.is_whitespace() || "'\"$`\\".contains(c)) {
            parts.push(format!("'{}'", a.replace('\'', "'\\''")));
        } else {
            parts.push(a);
        }
    }
    parts.join(" ")
}

/// The command line with each file path cut to its name: the full one is
/// in the tooltip. URLs and OCI references stay whole.
fn short_command(cmd: &str) -> String {
    cmd.split(' ')
        .map(|w| {
            if w.contains("://") || !w.contains('/') {
                return w.to_string();
            }
            let (flag, path) = match w.split_once('=') {
                Some((f, p)) if f.starts_with("--") => (format!("{f}="), p),
                _ => (String::new(), w),
            };
            let name = path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(path);
            format!("{flag}{name}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The "pq" half-block mark in the brand gradient (from docs/assets).
fn mark(id: &str, class: &str) -> String {
    const CELLS: &[(u8, u8, u8)] = &[
        (0, 0, 20),
        (10, 0, 10),
        (20, 0, 10),
        (30, 10, 10),
        (50, 10, 10),
        (60, 0, 10),
        (70, 0, 10),
        (80, 0, 20),
        (0, 20, 20),
        (10, 30, 10),
        (20, 30, 10),
        (30, 20, 10),
        (50, 20, 10),
        (60, 30, 10),
        (70, 30, 10),
        (80, 20, 20),
        (0, 40, 20),
        (80, 40, 20),
    ];
    let mut rects = String::new();
    for (x, y, h) in CELLS {
        let _ = write!(
            rects,
            "<rect x=\"{x}\" y=\"{y}\" width=\"10\" height=\"{h}\"/>"
        );
    }
    format!(
        "<svg class=\"{class}\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 90 60\" aria-hidden=\"true\"><defs><linearGradient id=\"{id}\" gradientUnits=\"userSpaceOnUse\" x1=\"0\" y1=\"0\" x2=\"90\" y2=\"0\"><stop offset=\"0\" stop-color=\"#9575CD\"/><stop offset=\"1\" stop-color=\"#26C6DA\"/></linearGradient></defs><g fill=\"url(#{id})\" shape-rendering=\"crispEdges\">{rects}</g></svg>"
    )
}

const CHEVRON: &str = "<svg class=\"mt-1 size-4 shrink-0 text-zinc-400 transition-transform group-open:rotate-90 dark:text-zinc-500\" viewBox=\"0 0 20 20\" fill=\"currentColor\" aria-hidden=\"true\"><path fill-rule=\"evenodd\" d=\"M7.2 14.8a.75.75 0 0 1 0-1.06L10.94 10 7.2 6.26a.75.75 0 1 1 1.06-1.06l4.27 4.27a.75.75 0 0 1 0 1.06l-4.27 4.27a.75.75 0 0 1-1.06 0Z\" clip-rule=\"evenodd\"/></svg>";

const EXTERNAL: &str = "<svg class=\"size-3.5\" viewBox=\"0 0 20 20\" fill=\"currentColor\" aria-hidden=\"true\"><path d=\"M11 3a1 1 0 1 0 0 2h2.59l-6.3 6.3a1 1 0 1 0 1.42 1.4L15 6.42V9a1 1 0 1 0 2 0V4a1 1 0 0 0-1-1h-5Z\"/><path d=\"M5 5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2v-3a1 1 0 1 0-2 0v3H5V7h3a1 1 0 0 0 0-2H5Z\"/></svg>";

/// A block of code (a command, a config line) with a copy button.
fn code_block(code: &str) -> String {
    format!(
        "<div class=\"group/code relative mt-2\"><pre class=\"overflow-x-auto rounded-lg bg-zinc-950 px-4 py-3 pr-20 font-mono text-[13px] leading-relaxed text-zinc-100 ring-1 ring-zinc-900/10 dark:bg-black/40 dark:ring-white/10\"><code>{}</code></pre><button type=\"button\" data-copy data-js hidden class=\"absolute top-2 right-2 cursor-pointer rounded-md bg-white/10 px-2 py-1 text-xs font-medium text-zinc-200 ring-1 ring-white/15 hover:bg-white/20\">Copy</button></div>",
        escape(code)
    )
}

fn glossary_a(check: &str) -> String {
    format!(
        "<a class=\"inline-flex items-center gap-1 font-medium text-violet-700 underline decoration-violet-300 underline-offset-2 hover:decoration-violet-600 dark:text-violet-300 dark:decoration-violet-500/50\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">What this row means{EXTERNAL}</a>",
        escape(&glossary_link(check))
    )
}

/// A fix: why, the steps (with code), how to check. `same` points repeated
/// steps back to where they first appear (the plan does this, like the
/// terminal).
fn fix_html(
    fix: &Value,
    plan_no: Option<usize>,
    same: Option<&mut Vec<(Value, String)>>,
) -> String {
    let mut out = String::new();
    let summary = str_at(fix, "summary");
    if !summary.is_empty() {
        let _ = write!(
            out,
            "<p class=\"text-zinc-700 dark:text-zinc-300\">{}</p>",
            escape(summary)
        );
    }
    let steps: &[Value] = fix
        .get("steps")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if !steps.is_empty() {
        out.push_str("<ol class=\"mt-3 space-y-3\">");
        let mut same = same;
        for (j, s) in steps.iter().enumerate() {
            let letter = (b'a' + (j % 26) as u8) as char;
            let id = plan_no.map(|n| format!("{n}{letter}"));
            let marker = format!(
                "<span class=\"mt-px flex size-5 shrink-0 items-center justify-center rounded-full bg-zinc-100 font-mono text-[11px] font-semibold text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300\">{letter}</span>"
            );
            if let (Some(seen), Some(id)) = (same.as_deref_mut(), &id) {
                if let Some((_, first)) = seen.iter().find(|(v, _)| v == s) {
                    let _ = write!(
                        out,
                        "<li class=\"flex gap-3\">{marker}<p class=\"text-zinc-500 italic dark:text-zinc-400\">Same as <a class=\"underline underline-offset-2\" href=\"#step-{first}\">step {first}</a> above.</p></li>"
                    );
                    continue;
                }
                seen.push((s.clone(), id.clone()));
            }
            let anchor = id
                .as_ref()
                .map(|i| format!(" id=\"step-{i}\""))
                .unwrap_or_default();
            let _ = write!(
                out,
                "<li class=\"flex gap-3\"{anchor}>{marker}<div class=\"min-w-0 flex-1\"><p>{}</p>",
                escape(str_at(s, "text"))
            );
            if let Some(code) = s.get("code").and_then(Value::as_str) {
                out.push_str(&code_block(code));
            }
            out.push_str("</div></li>");
        }
        out.push_str("</ol>");
    }
    if let Some(v) = fix.get("verify").and_then(Value::as_str) {
        let _ = write!(
            out,
            "<div class=\"mt-4\"><p class=\"text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Check</p>{}</div>",
            code_block(v)
        );
    }
    out
}

/// Evidence as a definition list: protocol, groups, signature, certificate.
fn evidence_html(e: &Value) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut push = |k: &str, v: String| {
        if !v.is_empty() {
            pairs.push((k.to_string(), v));
        }
    };
    let proto = str_at(e, "protocol").to_uppercase();
    let version = str_at(e, "version");
    push(
        "Protocol",
        if version.is_empty() {
            escape(&proto)
        } else {
            escape(&format!("{proto} {version}"))
        },
    );
    push("Endpoint", mono(str_at(e, "endpoint")));
    push("Key exchange", mono(str_at(e, "key_exchange")));
    push("PQ group accepted", mono(str_at(e, "pq_key_exchange")));
    push("Signature", mono(str_at(e, "signature")));
    for (k, label) in [
        ("ssh_kex", "SSH key exchanges"),
        ("ssh_host_keys", "SSH host keys"),
    ] {
        if let Some(a) = e.get(k).and_then(Value::as_array) {
            let list: Vec<String> = a
                .iter()
                .filter_map(Value::as_str)
                .map(|s| {
                    format!(
                        "<span class=\"rounded bg-zinc-100 px-1.5 py-0.5 dark:bg-zinc-800\">{}</span>",
                        escape(s)
                    )
                })
                .collect();
            push(
                label,
                format!(
                    "<span class=\"flex flex-wrap gap-1 font-mono text-xs\">{}</span>",
                    list.join("")
                ),
            );
        }
    }
    if let Some(c) = e.get("cert").filter(|c| c.is_object()) {
        let alg = str_at(c, "key_algorithm");
        let key = match (
            c.get("curve").and_then(Value::as_str),
            c.get("key_size").and_then(Value::as_u64),
        ) {
            (Some(curve), _) => format!("{alg} {curve}"),
            (None, Some(n)) if alg == "RSA" => format!("RSA-{n}"),
            _ => alg.to_string(),
        };
        let pq = if c.get("pq").and_then(Value::as_bool) == Some(true) {
            " (post-quantum)"
        } else {
            " (classical)"
        };
        push("Certificate key", escape(&format!("{key}{pq}")));
        push("Subject", mono(str_at(c, "subject")));
        push("Issuer", mono(str_at(c, "issuer")));
        push(
            "Certificate signature",
            mono(str_at(c, "signature_algorithm")),
        );
        if let Some(t) = c.get("not_after_unix").and_then(Value::as_i64) {
            if t > 0 {
                push("Expires", escape(&utc(t as u64).0[..10]));
            }
        }
        push("SHA-256", mono(str_at(c, "sha256")));
    }
    // Anything newer than this code knows about.
    if let Some(o) = e.as_object() {
        for (k, v) in o {
            if !matches!(
                k.as_str(),
                "protocol"
                    | "version"
                    | "endpoint"
                    | "key_exchange"
                    | "pq_key_exchange"
                    | "signature"
                    | "ssh_kex"
                    | "ssh_host_keys"
                    | "cert"
            ) {
                push(&humanize(k), value_html(v, 1));
            }
        }
    }
    dl(&pairs)
}

fn mono(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!(
            "<span class=\"font-mono text-[13px] break-all\">{}</span>",
            escape(s)
        )
    }
}

/// Pairs of already-escaped HTML as a two-column definition list.
fn dl(pairs: &[(String, String)]) -> String {
    let mut out = String::from(
        "<dl class=\"grid grid-cols-1 gap-x-6 gap-y-1.5 text-sm sm:grid-cols-[minmax(0,11rem)_minmax(0,1fr)]\">",
    );
    for (k, v) in pairs {
        let _ = write!(
            out,
            "<dt class=\"text-zinc-500 dark:text-zinc-400\">{}</dt><dd class=\"min-w-0 text-zinc-800 dark:text-zinc-200\">{v}</dd>",
            escape(k)
        );
    }
    out.push_str("</dl>");
    out
}

/// "connections_total" -> "Connections total".
fn humanize(k: &str) -> String {
    let s = k.replace(['_', '-'], " ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => s,
    }
}

/// Any JSON value as escaped HTML: for summaries and evidence fields this
/// code doesn't know about.
fn value_html(v: &Value, depth: usize) -> String {
    match v {
        Value::Null => "<span class=\"text-zinc-400\">none</span>".into(),
        Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
        Value::Number(n) => format!("<span class=\"tabular-nums\">{n}</span>"),
        Value::String(s) => escape(s),
        _ if depth > 4 => mono(&v.to_string()),
        Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => a
            .iter()
            .map(|x| value_html(x, depth + 1))
            .collect::<Vec<_>>()
            .join(", "),
        Value::Array(a) => {
            let mut out = String::from("<ul class=\"space-y-2\">");
            for x in a {
                let _ = write!(
                    out,
                    "<li class=\"rounded-lg bg-zinc-50 p-3 ring-1 ring-zinc-200/70 dark:bg-white/[0.03] dark:ring-white/10\">{}</li>",
                    value_html(x, depth + 1)
                );
            }
            out.push_str("</ul>");
            out
        }
        Value::Object(o) => {
            let pairs: Vec<(String, String)> = o
                .iter()
                .map(|(k, x)| (humanize(k), value_html(x, depth + 1)))
                .collect();
            dl(&pairs)
        }
    }
}

/// Lowercased text the search box matches against.
fn search_text(r: &Row) -> String {
    let mut s = format!(
        "{} {} {} {} {} {}",
        r.asset,
        r.layer,
        r.detail,
        r.check,
        r.section,
        r.status.word()
    );
    if let Some(items) = r.v.get("items").and_then(Value::as_array) {
        for i in items {
            s.push(' ');
            s.push_str(str_at(i, "name"));
            s.push(' ');
            s.push_str(str_at(i, "detail"));
        }
    }
    if let Some(e) = r.v.get("evidence") {
        s.push(' ');
        s.push_str(str_at(e, "endpoint"));
        s.push(' ');
        s.push_str(str_at(e, "key_exchange"));
    }
    escape(&s.to_lowercase())
}

const INFERRED: &str = "<span class=\"rounded border border-dashed border-zinc-300 px-1 py-px text-[10px] font-medium tracking-wide text-zinc-500 uppercase dark:border-zinc-600 dark:text-zinc-400\" title=\"Inferred from versions or configuration, not tested with a handshake\">inferred</span>";

fn basis_text(b: &str) -> &str {
    match b {
        "inferred" => "Inferred from versions or configuration (no handshake)",
        "tested" => "Tested: pq-doctor did a handshake",
        "observed" => "Observed: negotiated in the captured handshake",
        other => other,
    }
}

/// One row of a findings table: a `<details>` whose summary is the row.
fn row_html(r: &Row, scope: &str) -> String {
    let basis = r.basis(scope);
    let inferred = if basis.as_deref() == Some("inferred") {
        INFERRED
    } else {
        ""
    };
    let items: &[Value] =
        r.v.get("items")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
    let more = if items.is_empty() {
        String::new()
    } else {
        format!(
            "<span class=\"ml-2 inline-flex rounded-full bg-zinc-100 px-1.5 text-[11px] font-medium text-zinc-600 tabular-nums dark:bg-zinc-800 dark:text-zinc-300\">{} item{}</span>",
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        )
    };
    let mut out = format!(
        "<div{} data-row=\"finding\" data-status=\"{}\" data-search=\"{}\" class=\"border-t border-zinc-200/80 first:border-t-0 dark:border-white/[0.07]\"><details class=\"group\"><summary class=\"grid cursor-pointer grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 px-4 py-3 hover:bg-zinc-50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-violet-500 md:grid-cols-[auto_minmax(0,15rem)_11.5rem_minmax(0,1fr)] md:gap-x-4 dark:hover:bg-white/[0.03]\">{CHEVRON}<div class=\"min-w-0 font-medium break-words text-zinc-900 dark:text-zinc-100\">{}{more}</div><div class=\"col-start-2 md:col-start-auto\"><span class=\"inline-flex items-center gap-1.5\">{}{inferred}</span></div><p class=\"col-start-2 min-w-0 text-sm leading-relaxed break-words text-zinc-600 md:col-start-auto dark:text-zinc-400\">{}</p></summary>",
        // An anchor for "Fix first" to link to.
        match str_at(r.v, "id") {
            "" => String::new(),
            id => format!(" id=\"row-{}\"", escape(id)),
        },
        key(r.status),
        search_text(r),
        escape(&r.title),
        badge(r.status),
        escape(&r.detail)
    );
    out.push_str("<div class=\"space-y-5 border-t border-dashed border-zinc-200 bg-zinc-50/60 px-4 py-4 text-sm md:pl-11 dark:border-white/10 dark:bg-white/[0.02]\">");
    if !items.is_empty() {
        out.push_str("<div><h4 class=\"mb-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Items</h4><div class=\"overflow-x-auto rounded-lg ring-1 ring-zinc-200 dark:ring-white/10\"><table class=\"w-full text-left text-sm\"><tbody class=\"divide-y divide-zinc-200 bg-white dark:divide-white/[0.07] dark:bg-zinc-900\">");
        for i in items {
            let st = i
                .get("status")
                .and_then(parse_status)
                .map(badge)
                .unwrap_or_else(|| {
                    "<span class=\"text-zinc-400 dark:text-zinc-500\">no verdict</span>".into()
                });
            let _ = write!(
                out,
                "<tr><td class=\"px-3 py-2 align-top font-mono text-[13px] break-all text-zinc-800 dark:text-zinc-200\">{}</td><td class=\"px-3 py-2 align-top whitespace-nowrap\">{st}</td><td class=\"px-3 py-2 align-top text-zinc-600 dark:text-zinc-400\">{}</td></tr>",
                escape(str_at(i, "name")),
                escape(str_at(i, "detail"))
            );
        }
        out.push_str("</tbody></table></div></div>");
    }
    if let Some(e) = r.v.get("evidence").filter(|e| e.is_object()) {
        let _ = write!(
            out,
            "<div><h4 class=\"mb-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Evidence</h4>{}</div>",
            evidence_html(e)
        );
    }
    if let Some(f) = r.fix {
        let plan = r
            .fix_no
            .map(|n| {
                format!(
                    " <a class=\"ml-1 font-normal tracking-normal normal-case underline underline-offset-2\" href=\"#fix-{n}\">step {n} of the fix plan</a>"
                )
            })
            .unwrap_or_default();
        let _ = write!(
            out,
            "<div><h4 class=\"mb-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Fix{plan}</h4>{}</div>",
            fix_html(f, None, None)
        );
    }
    let mut facts = Vec::new();
    if let Some(b) = &basis {
        facts.push(escape(basis_text(b)));
    }
    if !r.check.is_empty() {
        facts.push(format!(
            "check <code class=\"font-mono text-[12px]\">{}</code>",
            escape(r.check)
        ));
    }
    let _ = write!(
        out,
        "<div class=\"flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-500 dark:text-zinc-400\"><span>{}</span>{}</div>",
        facts.join(" · "),
        glossary_a(r.check)
    );
    out.push_str("</div></details></div>");
    out
}

/// Counts per status, in the order of [`STATUSES`].
fn counts(rows: &[Row]) -> [usize; 5] {
    let mut c = [0; 5];
    for r in rows {
        if let Some(i) = STATUSES.iter().position(|s| *s == r.status) {
            c[i] += 1;
        }
    }
    c
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The one-line verdict and the status that colours it.
fn verdict(c: &[usize; 5]) -> (String, Status) {
    let [not_pq, partial, unknown, pq, info] = *c;
    let judged = not_pq + partial + pq;
    if judged == 0 {
        let mut parts = Vec::new();
        if unknown > 0 {
            parts.push(format!(
                "{unknown} row{} could not be tested",
                if unknown == 1 { "" } else { "s" }
            ));
        }
        if info > 0 {
            parts.push(format!(
                "{info} info row{} not judged",
                if info == 1 { "" } else { "s" }
            ));
        }
        let text = if parts.is_empty() {
            "Nothing to judge: no row here has a post-quantum verdict.".into()
        } else {
            format!("Nothing judged. {}.", parts.join("; "))
        };
        return (text, Status::Info);
    }
    if not_pq > 0 {
        let mut s = format!(
            "{not_pq} of {judged} {} {} not PQ ready.",
            if judged == 1 {
                "judged row"
            } else {
                "judged rows"
            },
            if not_pq == 1 { "is" } else { "are" }
        );
        if partial > 0 {
            let _ = write!(
                s,
                " {} partly ready.",
                plural(partial, "more is", "more are")
            );
        }
        return (s, Status::NotPq);
    }
    if partial > 0 {
        return (
            format!(
                "No judged row is classical-only, but {} only partly ready.",
                plural(partial, "is", "are")
            ),
            Status::Partial,
        );
    }
    if unknown > 0 {
        return (
            format!(
                "PQ ready on all {judged} judged row{}; {} row{} could not be tested.",
                if judged == 1 { "" } else { "s" },
                unknown,
                if unknown == 1 { "" } else { "s" }
            ),
            Status::Unknown,
        );
    }
    (
        "Every judged row pq-doctor checked is PQ ready.".into(),
        Status::Pq,
    )
}

/// The page.
pub fn render(report: &Value, meta: &Meta) -> String {
    let scope = str_at(report, "scope");
    let version = report
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let generated = report
        .get("generated_at_unix")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let empty: Vec<Value> = Vec::new();
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let mut rows: Vec<Row> = findings.iter().map(Row::new).collect();
    if let Some(fm) = &meta.fleet {
        for (r, g) in rows.iter_mut().zip(&fm.groups) {
            r.section = g.clone();
            if fm.group_by != "asset" && !r.asset.is_empty() {
                r.title = format!("{} · {}", r.asset, r.layer);
            }
        }
    }
    let mut n = 0;
    for r in &mut rows {
        if r.fix.is_some() {
            n += 1;
            r.fix_no = Some(n);
        }
    }
    let c = counts(&rows);

    // Dynamic CSS: the stacked bar's segment widths. Inline style
    // attributes would need 'unsafe-inline'; rules in the hashed <style>
    // don't.
    let total: usize = c.iter().sum();
    let mut dynamic = String::new();
    for (i, s) in STATUSES.iter().enumerate() {
        if total > 0 && c[i] > 0 {
            let _ = write!(
                dynamic,
                ".seg-{}{{width:{:.3}%}}",
                key(*s),
                c[i] as f64 * 100.0 / total as f64
            );
        }
    }
    let style = format!("{CSS}\n{dynamic}");

    let title = format!("pq-doctor · {}", scope_title(scope));
    let mut out = String::with_capacity(64 * 1024 + findings.len() * 2048);
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"{}\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"generator\" content=\"pq-doctor {}\">\n<title>{}</title>\n<style>{style}</style>\n<script>{SCRIPT}</script>\n</head>\n",
        escape(&csp(&style, SCRIPT)),
        escape(version),
        escape(&title)
    );
    out.push_str("<body class=\"min-h-screen bg-zinc-50 font-sans text-zinc-900 antialiased dark:bg-zinc-950 dark:text-zinc-100\">\n<div class=\"h-1 bg-linear-to-r from-brand-purple to-brand-teal\"></div>\n<div class=\"mx-auto max-w-6xl px-4 pb-16 sm:px-6 lg:px-8\">\n");

    out.push_str(&header(
        scope,
        version,
        generated,
        meta,
        report.get("labels"),
        str_at(report, "profile"),
        report.get("nist"),
    ));
    if let Some(warning) = report
        .get("nist_catalog")
        .and_then(|c| c.get("warning"))
        .and_then(Value::as_str)
    {
        let _ = write!(
            out,
            "<div class=\"mx-auto max-w-6xl px-4 pt-4 sm:px-6 lg:px-8\"><p role=\"alert\" class=\"rounded-xl bg-amber-50 px-4 py-3 text-sm font-medium text-amber-900 ring-1 ring-amber-200 dark:bg-amber-950/50 dark:text-amber-200 dark:ring-amber-500/30\">{}</p></div>",
            escape(warning)
        );
    }
    out.push_str(&summary_card(report, scope, &rows, &c));
    if let Some(fm) = &meta.fleet {
        out.push_str(&assets_table(report, fm));
    }

    let plan = fix_plan(&rows, meta.heal);
    if meta.heal {
        out.push_str(&plan);
    }
    out.push_str(&toolbar(&c, total, meta.fleet.is_some()));
    out.push_str(&tables(&rows, scope, meta.heal));
    if !meta.heal {
        out.push_str(&plan);
    }
    out.push_str(&footer(version, meta, &contacted(&rows, scope)));
    out.push_str("</div>\n");
    // The report itself, for the JSON and CSV exports. Not executed
    // (application/json), and `<` is escaped so no value can close the tag.
    let data = serde_json::to_string(report)
        .unwrap_or_else(|_| "null".into())
        .replace('<', "\\u003c");
    let _ = writeln!(
        out,
        "<script type=\"application/json\" id=\"pq-data\">{data}</script>"
    );
    out.push_str("</body>\n</html>\n");
    out
}

fn header(
    scope: &str,
    version: &str,
    generated: u64,
    meta: &Meta,
    labels: Option<&Value>,
    profile: &str,
    nist: Option<&Value>,
) -> String {
    let (when, iso) = utc(generated);
    let mut facts = Vec::new();
    // `--profile cnsa2` (or a fleet of mixed ones): say what PQ ready means.
    let profile_label = match profile {
        "cnsa2" => Some("CNSA 2.0"),
        "nist" => Some("NIST"),
        "mixed" => Some("mixed"),
        _ => None,
    };
    if let Some(p) = profile_label {
        facts.push(format!(
            "<div><dt class=\"text-zinc-500 dark:text-zinc-400\">Profile</dt><dd class=\"font-medium\">{p}</dd></div>"
        ));
    }
    if profile == "nist" {
        let as_of = nist
            .and_then(|n| n.get("as_of"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !as_of.is_empty() {
            facts.push(format!(
                "<div><dt class=\"text-zinc-500 dark:text-zinc-400\">NIST</dt><dd class=\"font-medium\">as of {}</dd></div>",
                escape(as_of)
            ));
        }
    }
    if let Some(h) = &meta.host {
        facts.push(format!(
            "<div><dt class=\"text-zinc-500 dark:text-zinc-400\">Host</dt><dd class=\"font-medium\">{}</dd></div>",
            escape(h)
        ));
    }
    // `--asset-label k=v`, as chips next to the host.
    if let Some(Value::Object(m)) = labels {
        if !m.is_empty() {
            let chips: String = m
                .iter()
                .map(|(k, v)| {
                    format!(
                        "<span class=\"inline-flex rounded-md bg-zinc-100 px-1.5 py-0.5 font-mono text-xs text-zinc-700 ring-1 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-200 dark:ring-white/10\">{}={}</span>",
                        escape(k),
                        escape(v.as_str().unwrap_or_default())
                    )
                })
                .collect();
            facts.push(format!(
                "<div><dt class=\"text-zinc-500 dark:text-zinc-400\">Labels</dt><dd class=\"flex flex-wrap gap-1\">{chips}</dd></div>"
            ));
        }
    }
    facts.push(format!(
        "<div><dt class=\"text-zinc-500 dark:text-zinc-400\">Generated</dt><dd class=\"font-medium\"><time data-local datetime=\"{iso}\">{when}</time></dd></div>"
    ));
    facts.push(format!(
        "<div><dt class=\"text-zinc-500 dark:text-zinc-400\">pq-doctor</dt><dd class=\"font-medium tabular-nums\">{}</dd></div>",
        escape(version)
    ));
    format!(
        "<header class=\"pt-8 pb-6 sm:pt-10\">\
<div class=\"flex items-start justify-between gap-4\">\
<div class=\"flex items-center gap-4\">{}\
<div><p class=\"font-mono text-xl font-bold tracking-tight sm:text-2xl\">pq-doctor</p>\
<p class=\"font-mono text-sm text-zinc-500 dark:text-zinc-400\">post-<span class=\"bg-linear-to-r from-brand-purple to-brand-teal bg-clip-text font-bold text-transparent\">QUANTUM</span> readiness, layer by layer</p></div></div>\
<button id=\"theme\" type=\"button\" data-js hidden class=\"inline-flex cursor-pointer items-center gap-2 rounded-lg bg-white px-3 py-1.5 text-sm font-medium text-zinc-700 shadow-xs ring-1 ring-zinc-200 hover:bg-zinc-50 dark:bg-zinc-900 dark:text-zinc-200 dark:ring-white/10 dark:hover:bg-zinc-800\" aria-label=\"Switch between light and dark\">\
<svg class=\"size-4 dark:hidden\" viewBox=\"0 0 20 20\" fill=\"currentColor\" aria-hidden=\"true\"><path d=\"M7.455 2.004a.75.75 0 0 1 .26.77 7 7 0 0 0 9.958 7.967.75.75 0 0 1 1.067.853A8.5 8.5 0 1 1 6.647 1.921a.75.75 0 0 1 .808.083Z\"/></svg>\
<svg class=\"hidden size-4 dark:block\" viewBox=\"0 0 20 20\" fill=\"currentColor\" aria-hidden=\"true\"><path d=\"M10 2a.75.75 0 0 1 .75.75v1.5a.75.75 0 0 1-1.5 0v-1.5A.75.75 0 0 1 10 2Zm0 13a.75.75 0 0 1 .75.75v1.5a.75.75 0 0 1-1.5 0v-1.5A.75.75 0 0 1 10 15Zm0-9a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM15.66 4.34a.75.75 0 0 1 0 1.06l-1.06 1.06a.75.75 0 1 1-1.06-1.06l1.06-1.06a.75.75 0 0 1 1.06 0Zm-9.2 9.2a.75.75 0 0 1 0 1.06L5.4 15.66a.75.75 0 0 1-1.06-1.06l1.06-1.06a.75.75 0 0 1 1.06 0ZM18 10a.75.75 0 0 1-.75.75h-1.5a.75.75 0 0 1 0-1.5h1.5A.75.75 0 0 1 18 10ZM5 10a.75.75 0 0 1-.75.75h-1.5a.75.75 0 0 1 0-1.5h1.5A.75.75 0 0 1 5 10Zm10.66 5.66a.75.75 0 0 1-1.06 0l-1.06-1.06a.75.75 0 1 1 1.06-1.06l1.06 1.06a.75.75 0 0 1 0 1.06Zm-9.2-9.2a.75.75 0 0 1-1.06 0L4.34 5.4A.75.75 0 0 1 5.4 4.34l1.06 1.06a.75.75 0 0 1 0 1.06Z\"/></svg>\
<span class=\"dark:hidden\">Dark</span><span class=\"hidden dark:inline\">Light</span></button></div>\
<div class=\"mt-8 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between\">\
<div class=\"min-w-0\"><p class=\"text-sm font-semibold tracking-wide text-violet-700 uppercase dark:text-violet-300\">{}</p>\
<p class=\"mt-1 font-mono text-sm break-words text-zinc-600 dark:text-zinc-400\" title=\"{}\"><span class=\"select-none text-zinc-400 dark:text-zinc-600\">$ </span>{}</p></div>\
<dl class=\"flex shrink-0 flex-wrap gap-x-8 gap-y-2 text-sm\">{}</dl></div></header>\n",
        mark("pqg-head", "h-10 w-auto sm:h-12"),
        escape(scope_title(scope)),
        escape(&meta.command),
        escape(&short_command(&meta.command)),
        facts.join("")
    )
}

const CARD: &str = "rounded-2xl bg-white shadow-sm ring-1 ring-zinc-200/80 dark:bg-zinc-900 dark:shadow-none dark:ring-white/10";

/// The report's coverage, or (for a report without one) the same count
/// from its rows.
fn coverage(report: &Value, c: &[usize; 5]) -> Coverage {
    report
        .get("coverage")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| {
            let [not_pq, partial, unknown, pq, _info] = c.map(|n| n as u64);
            Coverage::new(pq, partial, not_pq, unknown)
        })
}

fn summary_card(report: &Value, scope: &str, rows: &[Row], c: &[usize; 5]) -> String {
    let (line, _) = verdict(c);
    let total: usize = c.iter().sum();
    // `logs` counts connections, every other command its rows.
    let unit = if scope == "logs" {
        "connections"
    } else {
        "judged rows"
    };
    let [_, _, unknown, _, info] = *c;
    let cov = coverage(report, c)
        .line(unit)
        .map(|mut l| {
            if unknown > 0 {
                l.push_str(&format!(
                    "; {unknown} row{} could not be tested",
                    if unknown == 1 { "" } else { "s" }
                ));
            }
            if info > 0 {
                l.push_str(&format!(
                    "; {info} info row{} not judged",
                    if info == 1 { "" } else { "s" }
                ));
            }
            format!(
                "<p id=\"coverage\" class=\"mt-2 text-sm text-zinc-600 tabular-nums dark:text-zinc-400\" title=\"Only {unit} with a verdict count; partly ready counts as not yet PQ ready and info/unknown rows are left out. A count, not a score: Fix first says what matters most.\"><span class=\"font-semibold text-zinc-900 dark:text-zinc-100\">Coverage:</span> {}</p>",
                escape(&l)
            )
        })
        .unwrap_or_default();
    // The brand gradient, whatever the verdict: the status colours live in the tiles below.
    let fleet_assets = report
        .get("assets")
        .and_then(Value::as_array)
        .filter(|_| scope == "fleet")
        .map(Vec::len);
    let eyebrow = match fleet_assets {
        Some(n) => format!(
            "{} · {}",
            plural(n, "asset", "assets"),
            plural(total, "row", "rows")
        ),
        None => plural(total, "row", "rows"),
    };
    let eyebrow = match str_at(report, "profile") {
        "cnsa2" => format!("{eyebrow} · CNSA 2.0 profile"),
        "nist" => {
            let as_of = report
                .get("nist")
                .and_then(|n| n.get("as_of"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if as_of.is_empty() {
                format!("{eyebrow} · NIST profile")
            } else {
                format!("{eyebrow} · NIST profile · as of {as_of}")
            }
        }
        "mixed" => format!("{eyebrow} · mixed profiles"),
        _ => eyebrow,
    };
    if fleet_assets.is_some() {
        return fleet_card(report, rows, c, &eyebrow, &cov);
    }
    let mut out = format!(
        "<section class=\"{CARD} relative isolate overflow-hidden\" aria-labelledby=\"verdict\"><div aria-hidden=\"true\" class=\"pointer-events-none absolute inset-x-0 top-0 -z-10 h-72 bg-linear-to-br from-brand-purple/20 via-brand-teal/8 to-transparent mask-b-from-20% mask-b-to-100% print:hidden\"></div><div class=\"px-5 pt-6 pb-5 sm:px-8\"><p class=\"text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Verdict · {}</p><h1 id=\"verdict\" class=\"mt-1 bg-linear-to-r from-brand-purple to-brand-teal bg-clip-text text-2xl font-semibold tracking-tight text-balance text-transparent sm:text-3xl print:bg-none print:text-zinc-900\">{}</h1>{cov}</div><div class=\"px-5 pb-6 sm:px-8\">",
        eyebrow,
        escape(&line)
    );
    if rows.is_empty() {
        out.push_str("<p class=\"text-zinc-600 dark:text-zinc-400\">Nothing to report: no known services, ports or runtimes found.</p>");
    } else {
        // Tiles.
        out.push_str("<div class=\"grid grid-cols-2 gap-3 sm:grid-cols-5\">");
        for (i, s) in STATUSES.iter().enumerate() {
            let dim = if c[i] == 0 { " opacity-45" } else { "" };
            let _ = write!(
                out,
                "<div class=\"rounded-xl bg-zinc-50 px-4 py-3 ring-1 ring-zinc-200/70 dark:bg-white/[0.03] dark:ring-white/10{dim}\"><div class=\"flex items-center gap-2 text-sm font-medium text-zinc-600 dark:text-zinc-300\"><span class=\"size-2 rounded-full {}\" aria-hidden=\"true\"></span>{}</div><p class=\"mt-1 text-3xl font-semibold tracking-tight tabular-nums {}\">{}</p></div>",
                bg_class(*s),
                s.word(),
                if c[i] == 0 { "text-zinc-400 dark:text-zinc-500" } else { text_class(*s) },
                c[i]
            );
        }
        out.push_str("</div>");
        // Stacked bar (widths from the dynamic CSS).
        out.push_str("<div class=\"mt-5 flex h-2.5 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800\" role=\"img\" aria-label=\"");
        let label: Vec<String> = STATUSES
            .iter()
            .enumerate()
            .filter(|(i, _)| c[*i] > 0)
            .map(|(i, s)| format!("{} {}", c[i], s.word()))
            .collect();
        out.push_str(&escape(&label.join(", ")));
        out.push_str("\">");
        for (i, s) in STATUSES.iter().enumerate() {
            if c[i] > 0 {
                let seg = match s {
                    Status::NotPq => "seg-not_pq bg-notpq",
                    Status::Partial => "seg-partial bg-partial",
                    Status::Unknown => "seg-unknown bg-unknown",
                    Status::Pq => "seg-pq bg-pq",
                    Status::Info => "seg-info bg-info",
                };
                let _ = write!(
                    out,
                    "<div class=\"{seg} h-full border-r-2 border-white last:border-r-0 dark:border-zinc-900\" title=\"{} {}\"></div>",
                    c[i],
                    s.word()
                );
            }
        }
        out.push_str("</div>");
        // Fix first: rows that are not PQ ready, then partly ready, that have a fix.
        let mut first: Vec<&Row> = rows
            .iter()
            .filter(|r| r.fix.is_some() && r.status == Status::NotPq)
            .collect();
        first.extend(
            rows.iter()
                .filter(|r| r.fix.is_some() && r.status == Status::Partial),
        );
        let fixable = rows.iter().filter(|r| r.fix.is_some()).count();
        if !first.is_empty() {
            let _ = write!(
                out,
                "<div class=\"mt-6\"><div class=\"flex items-baseline justify-between gap-4\"><h2 class=\"text-sm font-semibold text-zinc-900 dark:text-zinc-100\">Fix first</h2><a class=\"text-sm font-medium text-violet-700 hover:underline dark:text-violet-300\" href=\"#plan\">Full plan: {} →</a></div><ol class=\"mt-2 divide-y divide-zinc-200/80 overflow-hidden rounded-xl ring-1 ring-zinc-200/80 dark:divide-white/[0.07] dark:ring-white/10\">",
                plural(fixable, "step", "steps")
            );
            for r in first.iter().take(5) {
                let n = r.fix_no.unwrap_or(0);
                let why = r.fix.map(|f| str_at(f, "summary")).unwrap_or("");
                let _ = write!(
                    out,
                    "<li><a class=\"flex items-start gap-3 px-4 py-2.5 hover:bg-zinc-50 dark:hover:bg-white/[0.03]\" href=\"#fix-{n}\"><span class=\"mt-0.5 w-6 shrink-0 font-mono text-xs font-semibold text-zinc-400 tabular-nums\">{n}.</span><span class=\"min-w-0 flex-1\"><span class=\"flex flex-wrap items-center gap-x-2 gap-y-1\"><span class=\"font-medium text-zinc-900 dark:text-zinc-100\">{}</span>{}</span><span class=\"mt-0.5 line-clamp-1 text-sm text-zinc-500 dark:text-zinc-400\">{}</span></span></a></li>",
                    escape(&r.title),
                    badge(r.status),
                    escape(why)
                );
            }
            out.push_str("</ol>");
            if first.len() > 5 {
                let _ = write!(
                    out,
                    "<p class=\"mt-2 text-sm text-zinc-500 dark:text-zinc-400\">and {} more in the <a class=\"underline underline-offset-2\" href=\"#plan\">fix plan</a>.</p>",
                    first.len() - 5
                );
            }
            out.push_str("</div>");
        }
    }
    // A summary object other commands add (pcap's connection totals, heal's
    // grouped actions): shown as-is, escaped.
    if let Some(s) = report
        .get("summary")
        .filter(|s| !s.is_null() && fleet_assets.is_none())
    {
        let heading = match scope {
            "pcap" => "Capture summary",
            "logs" => "Log summary",
            "heal" => "Plan summary",
            _ => "Summary",
        };
        let _ = write!(
            out,
            "<div class=\"mt-6 border-t border-zinc-200/80 pt-5 dark:border-white/10\"><h2 class=\"mb-3 text-sm font-semibold text-zinc-900 dark:text-zinc-100\">{heading}</h2>{}</div>",
            value_html(s, 0)
        );
    }
    if let Some(x) = report.get("exposure").filter(|x| x.is_object()) {
        out.push_str(&exposure_html(x, nist_context(report).as_deref()));
    }
    out.push_str("</div></section>\n");
    out
}

/// The fleet's verdict card: how many assets need action, what to fix
/// first (grouped by cause, from `summary.causes`), and the counts.
fn fleet_card(report: &Value, rows: &[Row], c: &[usize; 5], eyebrow: &str, cov: &str) -> String {
    let empty = Vec::new();
    let assets = report
        .get("assets")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let causes = report
        .get("summary")
        .and_then(|s| s.get("causes"))
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let need = assets
        .iter()
        .filter(|a| {
            matches!(
                a.get("worst").and_then(parse_status),
                Some(Status::NotPq | Status::Partial)
            )
        })
        .count();
    let bad = c[0] + c[1];
    let rows_of = |x: &Value| x.get("rows").and_then(Value::as_array).map_or(0, Vec::len);
    let headline = if need > 0 {
        format!(
            "{need} of {} need action.",
            plural(assets.len(), "asset", "assets")
        )
    } else if c[2] > 0 {
        format!(
            "No asset has rows that aren't PQ ready; {} unknown.",
            plural(c[2], "row is", "rows are")
        )
    } else {
        "Every asset is PQ ready.".to_string()
    };
    let shown = causes.len().min(3);
    let covered: usize = causes.iter().take(shown).map(rows_of).sum();
    let sub = if shown == 0 {
        String::new()
    } else if shown == causes.len() {
        format!(
            "{} below {} all {} that aren't ready.",
            if shown == 1 {
                "The fix".to_string()
            } else {
                format!("These {shown} fixes")
            },
            if shown == 1 { "covers" } else { "cover" },
            plural(bad, "row", "rows")
        )
    } else {
        format!(
            "{} {covered} of the {} that aren't ready.",
            if shown == 1 {
                "The first fix below covers".to_string()
            } else {
                format!("The first {shown} fixes below cover")
            },
            plural(bad, "row", "rows")
        )
    };
    let mut out = format!(
        "<section class=\"{CARD} relative isolate overflow-hidden\" aria-labelledby=\"verdict\"><div aria-hidden=\"true\" class=\"pointer-events-none absolute inset-x-0 top-0 -z-10 h-72 bg-linear-to-br from-brand-purple/20 via-brand-teal/8 to-transparent mask-b-from-20% mask-b-to-100% print:hidden\"></div><div class=\"px-5 pt-6 pb-5 sm:px-8\"><p class=\"text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Fleet · {}</p><h1 id=\"verdict\" class=\"mt-1 bg-linear-to-r from-brand-purple to-brand-teal bg-clip-text text-2xl font-semibold tracking-tight text-balance text-transparent sm:text-3xl print:bg-none print:text-zinc-900\">{}</h1>",
        escape(eyebrow),
        escape(&headline)
    );
    if !sub.is_empty() {
        let _ = write!(
            out,
            "<p class=\"mt-2 text-zinc-700 dark:text-zinc-300\">{}</p>",
            escape(&sub)
        );
    }
    out.push_str(cov);
    out.push_str("</div><div class=\"px-5 pb-6 sm:px-8\">");
    // The bar, with one line of counts under it (no tiles: the causes come first).
    let total: usize = c.iter().sum();
    if total > 0 {
        out.push_str("<div class=\"flex h-2 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800\" aria-hidden=\"true\">");
        for (i, s) in STATUSES.iter().enumerate() {
            if c[i] > 0 {
                let _ = write!(
                    out,
                    "<div class=\"seg-{} {} h-full border-r-2 border-white last:border-r-0 dark:border-zinc-900\"></div>",
                    key(*s),
                    bg_class(*s)
                );
            }
        }
        out.push_str("</div><p class=\"mt-2 flex flex-wrap gap-x-4 gap-y-1 text-sm text-zinc-600 tabular-nums dark:text-zinc-400\">");
        for (i, s) in STATUSES.iter().enumerate() {
            if c[i] > 0 {
                let _ = write!(
                    out,
                    "<span class=\"inline-flex items-center gap-1.5\"><span class=\"size-2 rounded-full {}\" aria-hidden=\"true\"></span><span class=\"font-semibold text-zinc-900 dark:text-zinc-100\">{}</span> {}</span>",
                    bg_class(*s),
                    c[i],
                    s.word()
                );
            }
        }
        out.push_str("</p>");
    }
    if !causes.is_empty() {
        out.push_str("<div class=\"mt-6\"><h2 class=\"text-sm font-semibold text-zinc-900 dark:text-zinc-100\">Fix first</h2><ol class=\"mt-2 space-y-2\">");
        for (i, x) in causes.iter().take(5).enumerate() {
            out.push_str(&cause_html(i + 1, x, rows));
        }
        out.push_str("</ol>");
        if causes.len() > 5 {
            let _ = write!(
                out,
                "<details class=\"group/more mt-2\"><summary class=\"cursor-pointer text-sm font-medium text-violet-700 hover:underline dark:text-violet-300\">{} more {}</summary><ol class=\"mt-2 space-y-2\">",
                causes.len() - 5,
                if causes.len() - 5 == 1 { "cause" } else { "causes" }
            );
            for (i, x) in causes.iter().enumerate().skip(5) {
                out.push_str(&cause_html(i + 1, x, rows));
            }
            out.push_str("</ol></details>");
        }
        out.push_str("</div>");
    }
    if let Some(x) = report.get("exposure").filter(|x| x.is_object()) {
        let _ = write!(
            out,
            "<details class=\"mt-6 border-t border-zinc-200/80 pt-4 dark:border-white/10\"><summary class=\"cursor-pointer text-sm font-semibold text-zinc-900 dark:text-zinc-100\">Classical public-key exposure <span class=\"font-normal text-zinc-500 dark:text-zinc-400\">(an inventory)</span></summary>{}</details>",
            exposure_html(x, nist_context(report).as_deref())
        );
    }
    out.push_str("</div></section>\n");
    out
}

/// One cause in "Fix first": what is wrong, what to do, where; the rows and
/// the first row's steps when opened.
fn cause_html(n: usize, x: &Value, rows: &[Row]) -> String {
    let empty = Vec::new();
    let assets = list_of(x.get("assets"));
    let crows = x.get("rows").and_then(Value::as_array).unwrap_or(&empty);
    let place = if assets.len() <= 3 {
        assets.join(", ")
    } else {
        plural(assets.len(), "asset", "assets")
    };
    let worst = if crows
        .iter()
        .any(|r| r.get("status").and_then(parse_status) == Some(Status::NotPq))
    {
        Status::NotPq
    } else {
        Status::Partial
    };
    let mut out = format!(
        "<li><details class=\"group rounded-xl bg-white ring-1 ring-zinc-200/80 dark:bg-white/[0.02] dark:ring-white/10\"><summary class=\"flex cursor-pointer items-start gap-3 px-4 py-3 hover:bg-zinc-50 dark:hover:bg-white/[0.03]\"><span class=\"mt-0.5 w-5 shrink-0 font-mono text-xs font-semibold text-zinc-400 tabular-nums\">{n}.</span><span class=\"min-w-0 flex-1\"><span class=\"flex flex-wrap items-center gap-x-2 gap-y-1\"><span class=\"font-medium text-zinc-900 dark:text-zinc-100\">{}</span>{}</span><span class=\"mt-0.5 block text-sm text-zinc-700 dark:text-zinc-300\">{}</span><span class=\"mt-0.5 block text-xs text-zinc-500 dark:text-zinc-400\">{} · {}</span></span>{CHEVRON}</summary><div class=\"border-t border-zinc-200/80 px-4 py-3 text-sm dark:border-white/[0.07]\"><ul class=\"space-y-1\">",
        escape(str_at(x, "title")),
        badge(worst),
        escape(str_at(x, "action")),
        escape(&place),
        plural(crows.len(), "row", "rows")
    );
    let mut steps: Option<(&Row, &Value)> = None;
    // Up to 25 rows here; the rest are in the list below.
    const LISTED: usize = 25;
    for cr in crows.iter().take(LISTED) {
        let id = str_at(cr, "id");
        let st = cr
            .get("status")
            .and_then(parse_status)
            .unwrap_or(Status::NotPq);
        let _ = write!(
            out,
            "<li class=\"flex flex-wrap items-center gap-2\"><a class=\"text-violet-700 underline decoration-violet-300 underline-offset-2 hover:decoration-violet-600 dark:text-violet-300 dark:decoration-violet-500/50\" href=\"#row-{}\">{} · {}</a>{}</li>",
            escape(id),
            escape(str_at(cr, "asset")),
            escape(str_at(cr, "layer")),
            badge(st)
        );
        if steps.is_none() {
            if let Some(r) = rows.iter().find(|r| str_at(r.v, "id") == id) {
                if let Some(f) = r.fix {
                    steps = Some((r, f));
                }
            }
        }
    }
    if crows.len() > LISTED {
        let more = crows.len() - LISTED;
        let more = plural(more, "more row", "more rows");
        // A library cause can be found by its name in the rows' details.
        match str_at(x, "key").strip_prefix("lib:") {
            Some(lib) => {
                let _ = write!(
                    out,
                    "<li class=\"text-zinc-500 dark:text-zinc-400\">and {more}: <button type=\"button\" data-goto=\"{}\" class=\"cursor-pointer text-violet-700 underline underline-offset-2 dark:text-violet-300\">show them all</button></li>",
                    escape(&lib.to_lowercase())
                );
            }
            None => {
                let _ = write!(
                    out,
                    "<li class=\"text-zinc-500 dark:text-zinc-400\">and {more} in the list below</li>"
                );
            }
        }
    }
    out.push_str("</ul>");
    if let Some((r, f)) = steps {
        let _ = write!(
            out,
            "<p class=\"mt-4 text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">Steps for {}{}</p><div class=\"mt-1\">{}</div>",
            escape(&r.title),
            if crows.len() > 1 {
                "; each row has its own steps"
            } else {
                ""
            },
            fix_html(f, None, None)
        );
    }
    out.push_str("</div></details></li>");
    out
}

fn nist_context(report: &Value) -> Option<String> {
    if str_at(report, "profile") != "nist" {
        return None;
    }
    Some(
        report
            .get("nist_catalog")
            .and_then(|c| c.get("dataset_version"))
            .and_then(Value::as_str)
            .unwrap_or(crate::nist::VENDORED_DATASET_VERSION)
            .to_string(),
    )
}

/// The classical public-key exposure: per algorithm, the rows using it;
/// the certificates with key and expiry. Neutral: what is in use.
fn exposure_html(x: &Value, nist: Option<&str>) -> String {
    let empty = Vec::new();
    let list = |k: &str| x.get(k).and_then(Value::as_array).unwrap_or(&empty);
    let rows = |u: &Value| -> String {
        list_of(u.get("rows"))
            .iter()
            .map(|r| mono(r))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let uses = |k: &str| -> Vec<(String, String)> {
        list(k)
            .iter()
            .map(|u| {
                let role = str_at(u, "role");
                let role = if role.is_empty() {
                    String::new()
                } else {
                    format!(", {role}")
                };
                let n = u.get("count").and_then(Value::as_u64).unwrap_or(0);
                (
                    format!(
                        "{} ({}{role}) · {}",
                        str_at(u, "algorithm"),
                        str_at(u, "family"),
                        plural(n as usize, "row", "rows")
                    ),
                    rows(u),
                )
            })
            .collect()
    };
    let h = |t: &str| {
        format!("<h4 class=\"mt-4 mb-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400\">{t}</h4>")
    };
    let mut out = String::from("<div class=\"mt-6 border-t border-zinc-200/80 pt-5 dark:border-white/10\"><h2 id=\"exposure\" class=\"mb-3 text-sm font-semibold text-zinc-900 dark:text-zinc-100\">Classical public-key exposure</h2>");
    let statement = str_at(x, "statement");
    let note = escape(str_at(x, "note"));
    match nist {
        Some(version) => {
            let _ = write!(
                out,
                "<p class=\"text-sm text-zinc-600 dark:text-zinc-400\">{} Context: <a class=\"inline-flex items-center gap-1 font-medium text-violet-700 underline decoration-violet-300 underline-offset-2 hover:decoration-violet-600 dark:text-violet-300 dark:decoration-violet-500/50\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">NIST timelines{EXTERNAL}</a>. NIST catalog <code>{}</code>.</p>",
                note,
                escape(crate::exposure::NIST_TIMELINES_URL),
                escape(version)
            );
        }
        None => {
            let _ = write!(
                out,
                "<p class=\"text-sm text-zinc-600 dark:text-zinc-400\">{} <a class=\"inline-flex items-center gap-1 font-medium text-violet-700 underline decoration-violet-300 underline-offset-2 hover:decoration-violet-600 dark:text-violet-300 dark:decoration-violet-500/50\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">Joint statement, 2 December 2026{EXTERNAL}</a></p>",
                note,
                escape(statement)
            );
        }
    }
    let kex = uses("key_exchange");
    if !kex.is_empty() {
        out.push_str(&h("Key exchange, classical only (no ML-KEM)"));
        out.push_str(&dl(&kex));
    }
    let sig = uses("signatures");
    if !sig.is_empty() {
        out.push_str(&h("Signatures and keys"));
        out.push_str(&dl(&sig));
    }
    let certs: Vec<(String, String)> = list("certificates")
        .iter()
        .map(|c| {
            let exp = c
                .get("not_after_unix")
                .and_then(Value::as_i64)
                .map(|t| format!("expires {}", crate::cert::date(t)))
                .unwrap_or_else(|| "expiry not given".into());
            let role = str_at(c, "role");
            let issuer = str_at(c, "issuer");
            let mut who = str_at(c, "subject").to_string();
            if !role.is_empty() {
                who.push_str(&format!(" ({role})"));
            }
            if !issuer.is_empty() && role != "root" {
                who.push_str(&format!(", signed by {issuer}"));
            }
            (
                format!("{} · {}", who, str_at(c, "key")),
                format!("{} · {}", escape(&exp), rows(c)),
            )
        })
        .collect();
    if !certs.is_empty() {
        out.push_str(&h("Certificates"));
        out.push_str(&dl(&certs));
    }
    out.push_str("</div>");
    out
}

fn list_of(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// A fleet's assets: one row each, with a search box and filters by
/// worst status.
fn assets_table(report: &Value, fm: &FleetMeta) -> String {
    let empty = Vec::new();
    let assets = report
        .get("assets")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    if assets.is_empty() {
        return String::new();
    }
    let grouped = fm.group_by != "asset";
    let worst_of = |a: &Value| {
        a.get("worst")
            .and_then(parse_status)
            .unwrap_or(Status::Info)
    };
    let mut chips = String::new();
    for s in STATUSES {
        let n = assets.iter().filter(|a| worst_of(a) == s).count();
        if n == 0 {
            continue;
        }
        let _ = write!(
            chips,
            "<button type=\"button\" data-achip=\"{}\" aria-pressed=\"false\" class=\"inline-flex cursor-pointer items-center gap-2 rounded-full bg-white px-3 py-1 text-sm font-medium text-zinc-700 ring-1 ring-zinc-200 hover:bg-zinc-50 aria-pressed:bg-violet-50 aria-pressed:ring-violet-400 dark:bg-zinc-900 dark:text-zinc-200 dark:ring-white/10 dark:hover:bg-zinc-800 dark:aria-pressed:bg-violet-500/20\"><span class=\"size-2 rounded-full {}\" aria-hidden=\"true\"></span>{}<span class=\"text-zinc-400 tabular-nums dark:text-zinc-500\">{n}</span></button>",
            key(s),
            bg_class(s),
            s.word()
        );
    }
    let th =
        "px-4 py-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400";
    let mut out = format!(
        "<section class=\"{CARD} mt-8 overflow-hidden\" aria-labelledby=\"assets-h\"><div class=\"flex flex-col gap-3 border-b border-zinc-200/80 px-5 py-4 lg:flex-row lg:items-center lg:justify-between dark:border-white/[0.07]\"><h2 id=\"assets-h\" class=\"text-lg font-semibold tracking-tight\">Assets<span class=\"ml-2 text-sm font-normal text-zinc-400 tabular-nums dark:text-zinc-500\">{}</span></h2><div data-js hidden class=\"flex flex-col gap-3 lg:flex-row lg:items-center\"><div class=\"flex flex-wrap items-center gap-2\" role=\"group\" aria-label=\"Filter assets by worst status\">{chips}</div><label class=\"relative block lg:w-64\"><span class=\"sr-only\">Search assets</span><input id=\"aq\" type=\"search\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"Search assets, OS, labels…\" class=\"w-full rounded-lg bg-white px-3 py-2 text-sm text-zinc-900 ring-1 ring-zinc-200 placeholder:text-zinc-400 focus:ring-2 focus:ring-violet-500 focus:outline-none dark:bg-zinc-900 dark:text-zinc-100 dark:ring-white/10\"></label></div></div><div class=\"overflow-x-auto\"><table class=\"w-full text-left text-sm\"><thead class=\"bg-zinc-50/80 dark:bg-white/[0.02]\"><tr>",
        assets.len()
    );
    if grouped {
        let _ = write!(out, "<th class=\"{th}\">Group</th>");
    }
    for h in [
        "Asset",
        "Scope",
        "OS",
        "Coverage",
        "Not PQ",
        "Partly",
        "Unknown",
        "Worst",
        "Generated",
    ] {
        let _ = write!(out, "<th class=\"{th}\">{h}</th>");
    }
    out.push_str(
        "</tr></thead><tbody class=\"divide-y divide-zinc-200 dark:divide-white/[0.07]\">",
    );
    let td = "px-4 py-2 align-top";
    // Worst first: what needs action at the top.
    let rank = |s: Status| match s {
        Status::NotPq => 0,
        Status::Partial => 1,
        Status::Unknown => 2,
        Status::Pq => 3,
        Status::Info => 4,
    };
    let count_of = |a: &Value, k: &str| {
        a.get("counts")
            .and_then(|c| c.get(k))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let mut assets: Vec<&Value> = assets.iter().collect();
    assets.sort_by(|a, b| {
        (
            rank(worst_of(a)),
            std::cmp::Reverse(count_of(a, "not_pq")),
            std::cmp::Reverse(count_of(a, "partial")),
        )
            .cmp(&(
                rank(worst_of(b)),
                std::cmp::Reverse(count_of(b, "not_pq")),
                std::cmp::Reverse(count_of(b, "partial")),
            ))
            .then_with(|| str_at(a, "asset").cmp(str_at(b, "asset")))
    });
    for a in assets {
        let worst = worst_of(a);
        let labels: Vec<String> = a
            .get("labels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default();
        let search = format!(
            "{} {} {} {} {} {}",
            str_at(a, "asset"),
            str_at(a, "scope"),
            str_at(a, "os"),
            str_at(a, "hostname"),
            str_at(a, "group"),
            labels.join(" ")
        )
        .to_lowercase();
        let cov = a.get("coverage").cloned().unwrap_or(Value::Null);
        let pct = cov
            .get("percent")
            .and_then(Value::as_u64)
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "n/a".into());
        let num = |k: &str| {
            a.get("counts")
                .and_then(|c| c.get(k))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        let _ = write!(
            out,
            "<tr data-asset=\"{}\" data-worst=\"{}\">",
            escape(&search),
            key(worst)
        );
        if grouped {
            let _ = write!(
                out,
                "<td class=\"{td} text-zinc-600 dark:text-zinc-400\">{}</td>",
                escape(str_at(a, "group"))
            );
        }
        let chips: String = labels
            .iter()
            .map(|l| {
                format!(
                    "<span class=\"inline-flex rounded-md bg-zinc-100 px-1.5 py-0.5 font-mono text-xs text-zinc-700 ring-1 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-200 dark:ring-white/10\">{}</span>",
                    escape(l)
                )
            })
            .collect();
        let (when, iso) = utc(a
            .get("generated_at_unix")
            .and_then(Value::as_u64)
            .unwrap_or(0));
        let _ = write!(
            out,
            "<td class=\"{td}\"><button type=\"button\" data-goto=\"{}\" title=\"Show this asset's rows\" class=\"cursor-pointer text-left font-medium break-all text-zinc-900 hover:text-violet-700 hover:underline dark:text-zinc-100 dark:hover:text-violet-300\">{}</button><div class=\"mt-1 flex flex-wrap gap-1\">{chips}</div></td><td class=\"{td} font-mono text-[13px]\">{}</td><td class=\"{td} text-zinc-600 dark:text-zinc-400\">{}</td><td class=\"{td} tabular-nums\">{pct}</td><td class=\"{td} tabular-nums\">{}</td><td class=\"{td} tabular-nums\">{}</td><td class=\"{td} tabular-nums\">{}</td><td class=\"{td} whitespace-nowrap\">{}</td><td class=\"{td} whitespace-nowrap text-zinc-500 dark:text-zinc-400\"><time data-local datetime=\"{iso}\">{when}</time></td></tr>",
            escape(&str_at(a, "asset").to_lowercase()),
            escape(str_at(a, "asset")),
            escape(str_at(a, "scope")),
            // A report's `os` is the machine that made it: the asset's own
            // only for a host audit.
            escape(if str_at(a, "scope") == "host" {
                str_at(a, "os")
            } else {
                "n/a"
            }),
            num("not_pq"),
            num("partial"),
            num("unknown"),
            badge(worst)
        );
    }
    out.push_str("</tbody></table></div><p id=\"aempty\" hidden class=\"px-6 py-6 text-center text-sm text-zinc-500 dark:text-zinc-400\">No assets match the filter.</p></section>\n");
    out
}

/// `need_action`: start with only the rows that need action shown (not PQ
/// ready, partly ready, unknown), with a button to show all; for fleets.
fn toolbar(c: &[usize; 5], total: usize, need_action: bool) -> String {
    if total == 0 {
        return String::new();
    }
    let mut chips = String::new();
    for (i, s) in STATUSES.iter().enumerate() {
        if c[i] == 0 {
            continue;
        }
        let pressed = match s {
            Status::NotPq => "aria-pressed:bg-notpq/10 aria-pressed:ring-notpq/50 dark:aria-pressed:bg-notpq/20",
            Status::Partial => "aria-pressed:bg-partial/15 aria-pressed:ring-partial/60 dark:aria-pressed:bg-partial/20",
            Status::Unknown => "aria-pressed:bg-unknown/10 aria-pressed:ring-unknown/50 dark:aria-pressed:bg-unknown/20",
            Status::Pq => "aria-pressed:bg-pq/10 aria-pressed:ring-pq/50 dark:aria-pressed:bg-pq/20",
            Status::Info => "aria-pressed:bg-info/10 aria-pressed:ring-info/50 dark:aria-pressed:bg-info/20",
        };
        let _ = write!(
            chips,
            "<button type=\"button\" data-chip=\"{}\" aria-pressed=\"{}\" class=\"inline-flex cursor-pointer items-center gap-2 rounded-full bg-white px-3 py-1 text-sm font-medium text-zinc-700 ring-1 ring-zinc-200 hover:bg-zinc-50 dark:bg-zinc-900 dark:text-zinc-200 dark:ring-white/10 dark:hover:bg-zinc-800 {pressed}\"><span class=\"size-2 rounded-full {}\" aria-hidden=\"true\"></span>{}<span class=\"text-zinc-400 tabular-nums dark:text-zinc-500\">{}</span></button>",
            key(*s),
            need_action && matches!(s, Status::NotPq | Status::Partial | Status::Unknown),
            bg_class(*s),
            s.word(),
            c[i]
        );
    }
    if need_action && c[3] + c[4] > 0 {
        chips.push_str("<button id=\"allrows\" type=\"button\" class=\"cursor-pointer rounded-lg px-2.5 py-1 text-sm font-medium text-violet-700 hover:bg-violet-50 dark:text-violet-300 dark:hover:bg-violet-500/10\">Show all rows</button>");
    }
    format!(
        "<div id=\"bar\" data-js hidden class=\"sticky top-0 z-10 -mx-4 mt-8 bg-zinc-50/85 px-4 py-3 backdrop-blur-md sm:-mx-6 sm:px-6 lg:-mx-8 lg:px-8 dark:bg-zinc-950/85\">\
<div class=\"flex flex-col gap-3 lg:flex-row lg:items-center\">\
<label class=\"relative block lg:w-80\"><span class=\"sr-only\">Search rows</span>\
<svg class=\"pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-zinc-400\" viewBox=\"0 0 20 20\" fill=\"currentColor\" aria-hidden=\"true\"><path fill-rule=\"evenodd\" d=\"M9 3.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11ZM2 9a7 7 0 1 1 12.45 4.39l3.08 3.08a.75.75 0 1 1-1.06 1.06l-3.08-3.08A7 7 0 0 1 2 9Z\" clip-rule=\"evenodd\"/></svg>\
<input id=\"q\" type=\"search\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"Search rows, details, hosts…\" class=\"w-full rounded-lg bg-white py-2 pr-3 pl-9 text-sm text-zinc-900 ring-1 ring-zinc-200 placeholder:text-zinc-400 focus:ring-2 focus:ring-violet-500 focus:outline-none dark:bg-zinc-900 dark:text-zinc-100 dark:ring-white/10\"></label>\
<div class=\"flex flex-wrap items-center gap-2\" role=\"group\" aria-label=\"Filter by status\">{chips}</div>\
<div class=\"flex items-center gap-3 lg:ml-auto\"><span id=\"count\" class=\"text-sm whitespace-nowrap text-zinc-500 tabular-nums dark:text-zinc-400\" aria-live=\"polite\"></span>\
<button id=\"expand\" type=\"button\" aria-pressed=\"false\" class=\"cursor-pointer whitespace-nowrap rounded-lg px-2.5 py-1.5 text-sm font-medium text-zinc-600 hover:bg-zinc-200/60 dark:text-zinc-300 dark:hover:bg-white/10\">Expand all</button>\
<div class=\"flex items-center rounded-lg bg-white ring-1 ring-zinc-200 dark:bg-zinc-900 dark:ring-white/10\" role=\"group\" aria-label=\"Export\">\
<button type=\"button\" data-export=\"pdf\" title=\"Open the print dialog: choose Save as PDF\" class=\"inline-flex cursor-pointer items-center gap-1.5 rounded-l-lg px-3 py-1.5 text-sm font-medium text-zinc-700 hover:bg-zinc-50 dark:text-zinc-200 dark:hover:bg-zinc-800\"><svg class=\"size-4 text-brand-purple\" viewBox=\"0 0 20 20\" fill=\"currentColor\" aria-hidden=\"true\"><path d=\"M10.75 2.75a.75.75 0 0 0-1.5 0v8.614L6.295 8.235a.75.75 0 1 0-1.09 1.03l4.25 4.5a.75.75 0 0 0 1.09 0l4.25-4.5a.75.75 0 0 0-1.09-1.03l-2.955 3.129V2.75Z\"/><path d=\"M3.5 12.75a.75.75 0 0 0-1.5 0v2.5A2.75 2.75 0 0 0 4.75 18h10.5A2.75 2.75 0 0 0 18 15.25v-2.5a.75.75 0 0 0-1.5 0v2.5c0 .69-.56 1.25-1.25 1.25H4.75c-.69 0-1.25-.56-1.25-1.25v-2.5Z\"/></svg>PDF</button>\
<button type=\"button\" data-export=\"json\" title=\"Download the report as JSON\" class=\"cursor-pointer border-l border-zinc-200 px-3 py-1.5 text-sm font-medium text-zinc-700 hover:bg-zinc-50 dark:border-white/10 dark:text-zinc-200 dark:hover:bg-zinc-800\">JSON</button>\
<button type=\"button\" data-export=\"md\" title=\"Download the rows as a Markdown table (tickets, wikis, PRs)\" class=\"cursor-pointer border-l border-zinc-200 px-3 py-1.5 text-sm font-medium text-zinc-700 hover:bg-zinc-50 dark:border-white/10 dark:text-zinc-200 dark:hover:bg-zinc-800\">Markdown</button>\
<button type=\"button\" data-export=\"csv\" title=\"Download the rows as CSV (spreadsheets)\" class=\"cursor-pointer rounded-r-lg border-l border-zinc-200 px-3 py-1.5 text-sm font-medium text-zinc-700 hover:bg-zinc-50 dark:border-white/10 dark:text-zinc-200 dark:hover:bg-zinc-800\">CSV</button>\
</div></div>\
</div></div>\n"
    )
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn tables(rows: &[Row], scope: &str, heal: bool) -> String {
    if rows.is_empty() {
        return String::new();
    }
    // Sections in the order their first row appears.
    let mut order: Vec<&str> = Vec::new();
    for r in rows {
        if !order.contains(&r.section.as_str()) {
            order.push(&r.section);
        }
    }
    let mut out = format!(
        "<main class=\"{}space-y-8\"><h2 class=\"sr-only\">Findings</h2>",
        if heal { "mt-10 " } else { "mt-4 " }
    );
    if heal {
        out.push_str(
            "<h2 class=\"text-lg font-semibold tracking-tight\">Every judged row checked</h2>",
        );
    }
    for (k, name) in order.iter().enumerate() {
        let in_sec: Vec<&Row> = rows.iter().filter(|r| r.section == *name).collect();
        let mut dots = String::new();
        for s in STATUSES {
            let n = in_sec.iter().filter(|r| r.status == s).count();
            if n > 0 {
                let _ = write!(
                    dots,
                    "<span class=\"inline-flex items-center gap-1.5\" title=\"{n} {}\"><span class=\"size-2 rounded-full {}\" aria-hidden=\"true\"></span><span class=\"tabular-nums\">{n}</span><span class=\"sr-only\"> {}</span></span>",
                    s.word(),
                    bg_class(s),
                    s.word()
                );
            }
        }
        let _ = write!(
            out,
            "<section data-group id=\"sec-{}-{k}\" aria-labelledby=\"h-sec-{k}\"><div class=\"mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1\"><h3 id=\"h-sec-{k}\" class=\"text-base font-semibold tracking-tight text-zinc-900 dark:text-zinc-100\">{}<span class=\"ml-2 text-sm font-normal text-zinc-400 tabular-nums dark:text-zinc-500\">{}</span></h3><div class=\"flex items-center gap-3 text-xs text-zinc-500 dark:text-zinc-400\">{dots}</div></div><div class=\"{CARD} overflow-hidden\"><div class=\"hidden grid-cols-[auto_minmax(0,15rem)_11.5rem_minmax(0,1fr)] gap-x-4 border-b border-zinc-200/80 bg-zinc-50/80 px-4 py-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase md:grid dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-zinc-400\" aria-hidden=\"true\"><span class=\"w-4\"></span><span>Layer</span><span>Status</span><span>Detail</span></div>",
            slug(name),
            escape(name),
            in_sec.len()
        );
        for r in in_sec {
            out.push_str(&row_html(r, scope));
        }
        out.push_str("</div></section>");
    }
    out.push_str("<p id=\"empty\" hidden class=\"rounded-2xl border border-dashed border-zinc-300 px-6 py-10 text-center text-sm text-zinc-500 dark:border-white/15 dark:text-zinc-400\">No rows match the filter.</p>");
    out.push_str("</main>\n");
    out
}

fn fix_plan(rows: &[Row], heal: bool) -> String {
    let todo: Vec<&Row> = rows.iter().filter(|r| r.fix.is_some()).collect();
    let mut out = format!(
        "<section id=\"plan\" class=\"{}\" aria-labelledby=\"plan-h\">",
        if heal { "mt-8 " } else { "mt-12 " }
    );
    if todo.is_empty() {
        if !rows.is_empty() {
            let _ = write!(
                out,
                "<h2 id=\"plan-h\" class=\"text-lg font-semibold tracking-tight\">Fix plan</h2><p class=\"mt-2 text-zinc-600 dark:text-zinc-400\">{} Nothing to fix.</p>",
                badge(Status::Pq)
            );
        }
        out.push_str("</section>\n");
        return out;
    }
    let _ = write!(
        out,
        "<div class=\"flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1\"><h2 id=\"plan-h\" class=\"text-lg font-semibold tracking-tight\">Fix plan <span class=\"ml-1 text-sm font-normal text-zinc-400 tabular-nums dark:text-zinc-500\">{}</span></h2><p class=\"text-sm text-zinc-500 dark:text-zinc-400\">pq-doctor changes nothing: run these yourself, then run pq-doctor again.</p></div><ol class=\"mt-4 space-y-4\">",
        plural(todo.len(), "thing to fix", "things to fix")
    );
    let mut seen: Vec<(Value, String)> = Vec::new();
    for r in todo {
        let n = r.fix_no.unwrap_or(0);
        let f = r.fix.unwrap_or(&Value::Null);
        let _ = write!(
            out,
            "<li id=\"fix-{n}\" data-row=\"fix\" data-status=\"{}\" data-search=\"{}\" class=\"{CARD} p-5 sm:p-6\"><div class=\"flex items-start gap-3\"><label class=\"mt-0.5 flex shrink-0 items-center\" title=\"Mark as done (not saved)\"><input type=\"checkbox\" class=\"peer size-4 cursor-pointer rounded accent-violet-600\"><span class=\"sr-only\">Done</span></label><div class=\"min-w-0 flex-1\"><div class=\"flex flex-wrap items-center gap-x-3 gap-y-1\"><span class=\"font-mono text-sm font-semibold text-zinc-400 tabular-nums\">{n}.</span><h3 class=\"font-semibold text-zinc-900 dark:text-zinc-100\">{}</h3>{}</div><p class=\"mt-2 text-sm text-zinc-600 dark:text-zinc-400\"><span class=\"font-medium text-zinc-500 dark:text-zinc-500\">Found </span>{}</p><div class=\"mt-3 text-sm\">{}</div><div class=\"mt-4 text-xs\">{}</div></div></div></li>",
            key(r.status),
            search_text(r),
            escape(&r.title),
            badge(r.status),
            escape(&r.detail),
            fix_html(f, Some(n), Some(&mut seen)),
            glossary_a(r.check)
        );
    }
    out.push_str("</ol></section>\n");
    out
}

/// The endpoints pq-doctor connected to, from the rows' evidence (not for
/// captures, where the handshakes were only read).
fn contacted(rows: &[Row], scope: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // A capture's handshakes were only read; a fleet's endpoints were
    // contacted by the machines that made its reports, not by merge.
    if scope == "pcap" || scope == "fleet" {
        return out;
    }
    for r in rows {
        if let Some(e) = r.v.get("evidence") {
            let ep = str_at(e, "endpoint");
            if !ep.is_empty() && !out.iter().any(|x| x == ep) {
                out.push(ep.to_string());
            }
        }
    }
    out
}

fn footer(version: &str, meta: &Meta, contacted: &[String]) -> String {
    let mut notes = String::new();
    if !contacted.is_empty() {
        let shown: Vec<String> = contacted
            .iter()
            .take(12)
            .map(|c| format!("<span class=\"font-mono text-[13px]\">{}</span>", escape(c)))
            .collect();
        let more = if contacted.len() > 12 {
            format!(" and {} more", contacted.len() - 12)
        } else {
            String::new()
        };
        let _ = write!(
            notes,
            "<p>pq-doctor connected to {}{more}.</p>",
            shown.join(", ")
        );
    }
    for line in meta.footer.lines().filter(|l| !l.trim().is_empty()) {
        let _ = write!(notes, "<p>{}</p>", escape(line));
    }
    format!(
        "<footer class=\"mt-16 border-t border-zinc-200 pt-6 text-sm text-zinc-500 dark:border-white/10 dark:text-zinc-400\"><div class=\"space-y-1.5\">{notes}<p>This report is a single self-contained file: opening it makes no network requests, so it can be attached to a ticket or emailed. Links to the docs open only when clicked.</p></div><div class=\"mt-6 flex flex-wrap items-center justify-between gap-4\"><div class=\"flex items-center gap-3\">{}<span>Generated by <span class=\"font-mono\">pq-doctor {}</span></span></div><a class=\"inline-flex items-center gap-1 hover:text-zinc-900 dark:hover:text-zinc-100\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">Findings glossary{EXTERNAL}</a></div></footer>\n",
        mark("pqg-foot", "h-4 w-auto"),
        escape(version),
        escape(GLOSSARY_URL)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Evidence, Finding, Item, Report};

    fn meta() -> Meta {
        Meta {
            command: "pq-doctor scan --format html".into(),
            host: Some("box".into()),
            footer: "Outbound rows made one request each to https://pq.cloudflareresearch.com/cdn-cgi/trace.".into(),
            heal: false,
            fleet: None,
        }
    }

    fn page(findings: Vec<Finding>, scope: &str) -> String {
        let coverage = Coverage::of(&findings);
        let r = {
            let mut r = Report::new(
                scope,
                findings,
                coverage,
                None,
                Default::default(),
                1_765_000_000,
            );
            r.version = "9.9.9";
            r
        };
        render(&serde_json::to_value(&r).unwrap(), &meta())
    }

    fn sample() -> Vec<Finding> {
        let mut nginx = Finding::new(
            "nginx config",
            Status::NotPq,
            "ssl_ecdh_curve pins classical groups",
        );
        nginx.fix = Some(crate::heal::Remedy {
            summary: "Let OpenSSL choose groups".into(),
            steps: vec![crate::heal::Step {
                text: "Edit nginx.conf".into(),
                code: Some("ssl_ecdh_curve X25519MLKEM768:X25519;".into()),
            }],
            verify: Some("pq-doctor scan".into()),
        });
        vec![
            Finding::new("System OpenSSL", Status::Pq, "OpenSSL 3.5 (inferred)"),
            nginx,
            Finding::new("Tailscale", Status::Partial, "WireGuard is not PQ"),
            Finding::new("Redis", Status::Unknown, "no answer"),
            Finding::new("SSH keys", Status::Info, "2 keys")
                .with_check("ssh-keys")
                .with_items(vec![Item {
                    name: "id_ed25519".into(),
                    status: None,
                    detail: "Ed25519".into(),
                }]),
            Finding::new("tls example.com:443", Status::Pq, "X25519MLKEM768").with_evidence(
                Evidence {
                    protocol: "tls".into(),
                    endpoint: Some("example.com:443".into()),
                    version: Some("1.3".into()),
                    key_exchange: Some("X25519MLKEM768".into()),
                    signature: Some("ecdsa_secp256r1_sha256".into()),
                    ..Default::default()
                },
            ),
        ]
    }

    #[test]
    fn escape_covers_html_and_attributes() {
        assert_eq!(
            escape("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
        assert_eq!(
            escape("\" onmouseover='x' & y"),
            "&quot; onmouseover=&#39;x&#39; &amp; y"
        );
        assert_eq!(escape("a\u{0}b\u{1b}[31m\nc"), "ab[31m\nc");
        assert_eq!(escape("ML-KEM · ünïcode"), "ML-KEM · ünïcode");
    }

    #[test]
    fn untrusted_values_render_escaped() {
        let evil = "<script>alert(1)</script>\" onmouseover=alert(2) x=\"";
        let mut f = Finding::new(evil, Status::NotPq, evil).with_items(vec![Item {
            name: evil.into(),
            status: Some(Status::Pq),
            detail: evil.into(),
        }]);
        f.evidence = Some(Evidence {
            protocol: "tls".into(),
            endpoint: Some(evil.into()),
            ..Default::default()
        });
        f.check = evil.into();
        let mut v = serde_json::to_value({
            let mut r = Report::new(
                evil,
                vec![f],
                Coverage::default(),
                None,
                Default::default(),
                0,
            );
            r.version = "1";
            r
        })
        .unwrap();
        v["findings"][0]["section"] = Value::String(evil.into());
        v["summary"] = serde_json::json!({ evil: [evil, { "k": evil }] });
        let m = Meta {
            command: evil.into(),
            host: Some(evil.into()),
            footer: evil.into(),
            heal: false,
            fleet: None,
        };
        let html = render(&v, &m);
        // The only <script> is ours, in the head.
        // One executable script (ours, in the head) plus the inert data block.
        assert_eq!(html.matches("<script>").count(), 1, "{html}");
        assert_eq!(
            html.matches("<script type=\"application/json\" id=\"pq-data\">")
                .count(),
            1
        );
        let data = html
            .split("id=\"pq-data\">")
            .nth(1)
            .unwrap()
            .split("</script>")
            .next()
            .unwrap();
        assert!(
            !data.contains('<'),
            "data block must not contain '<': {data}"
        );
        assert!(serde_json::from_str::<serde_json::Value>(data).is_ok());
        assert!(!html.contains("<script>alert"));
        let page = html
            .split("<script type=\"application/json\"")
            .next()
            .unwrap();
        assert!(!page.contains("\" onmouseover"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot; onmouseover"));
    }

    #[test]
    fn csp_hashes_match_the_embedded_style_and_script() {
        let html = page(sample(), "host");
        let csp = html
            .split("http-equiv=\"Content-Security-Policy\" content=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap()
            .replace("&#39;", "'");
        let script = html
            .split("<script>")
            .nth(1)
            .and_then(|r| r.split("</script>").next())
            .unwrap();
        let style = html
            .split("<style>")
            .nth(1)
            .and_then(|r| r.split("</style>").next())
            .unwrap();
        assert_eq!(script, SCRIPT);
        assert!(csp.starts_with("default-src 'none';"), "{csp}");
        assert!(
            csp.contains(&format!("script-src {};", csp_hash(script))),
            "{csp}"
        );
        assert!(
            csp.contains(&format!("style-src {};", csp_hash(style))),
            "{csp}"
        );
        assert!(!csp.contains("unsafe"));
        // No inline style attributes (CSP would block them) and no external
        // resources: only <a href> links point anywhere.
        assert!(!html.contains(" style=\""));
        for bad in [
            "<link",
            "<img",
            "<iframe",
            "src=\"http",
            "@import",
            "url(http",
        ] {
            assert!(!html.contains(bad), "{bad}");
        }
    }

    #[test]
    fn exposure_and_profile_are_shown() {
        let fs = crate::exposure::tests::sample();
        let coverage = Coverage::of(&fs);
        let mut r = Report::new(
            "probe",
            fs,
            coverage,
            None,
            Default::default(),
            1_765_000_000,
        );
        r.profile = "cnsa2".into();
        let html = render(&serde_json::to_value(&r).unwrap(), &meta());
        assert!(html.contains("Classical public-key exposure"));
        assert!(html.contains(crate::exposure::STATEMENT_URL));
        assert!(html.contains("tls:a-443"));
        assert!(html.contains("diffie-hellman-group14-sha256 (FFDH) · 1 row"));
        assert!(html.contains("RSA-2048 (RSA, certificate key) · 2 rows"));
        assert!(html.contains("CNSA 2.0 profile"));
        assert!(html.contains(">Profile</dt><dd class=\"font-medium\">CNSA 2.0<"));
        // The default profile says nothing about profiles.
        r.profile = "pq".into();
        let html = render(&serde_json::to_value(&r).unwrap(), &meta());
        assert!(!html.contains("CNSA"));
    }

    #[test]
    fn sha256_and_base64_are_right() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // echo -n abc | openssl dgst -sha256 -binary | base64
        assert_eq!(
            csp_hash("abc"),
            "'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='"
        );
    }

    #[test]
    fn every_status_and_section_renders() {
        let html = page(sample(), "host");
        for s in STATUSES {
            assert!(
                html.contains(&format!("data-status=\"{}\"", key(s))),
                "{s:?}"
            );
            assert!(html.contains(&format!("data-chip=\"{}\"", key(s))));
        }
        for sec in [
            "TLS libraries and policy",
            "Web servers and TLS endpoints",
            "Tunnels and VPNs",
            "Databases and services",
            "SSH",
        ] {
            assert!(html.contains(&format!(">{sec}<")), "{sec}");
        }
        assert!(
            html.contains("1 of 4 judged rows is not PQ ready."),
            "verdict"
        );
    }

    #[test]
    fn section_field_wins_and_summary_is_shown() {
        let mut v = serde_json::to_value({
            let mut r = Report::new(
                "pcap",
                sample(),
                Coverage::default(),
                None,
                Default::default(),
                0,
            );
            r.version = "1";
            r
        })
        .unwrap();
        v["findings"][0]["section"] = Value::String("Clients on the LAN".into());
        v["summary"] = serde_json::json!({ "connections": 120, "quic_connections": 7 });
        let html = render(&v, &meta());
        assert!(html.contains(">Clients on the LAN<"));
        assert!(html.contains("Capture summary"));
        assert!(html.contains("Quic connections"));
        assert!(html.contains(">120<"));
    }

    #[test]
    fn items_fix_and_evidence_appear() {
        let html = page(sample(), "host");
        assert!(html.contains("id_ed25519") && html.contains("no verdict"));
        assert!(html.contains("ssl_ecdh_curve X25519MLKEM768:X25519;"));
        assert!(html.contains("Let OpenSSL choose groups"));
        assert!(html.contains("id=\"fix-1\""));
        assert!(html.contains("href=\"#fix-1\""));
        assert!(html.contains("pq-doctor scan"));
        assert!(html.contains(&format!("{GLOSSARY_URL}#nginx")));
        assert!(html.contains("ecdsa_secp256r1_sha256") && html.contains("TLS 1.3"));
        assert!(html.contains(">inferred<"));
        assert!(html.contains("Tested: pq-doctor did a handshake"));
        assert!(html.contains("cdn-cgi/trace"));
        assert!(html.contains(
            "pq-doctor connected to <span class=\"font-mono text-[13px]\">example.com:443</span>."
        ));
        assert!(html.contains("2025-12-06"));
    }

    #[test]
    fn heal_puts_the_plan_first_and_repeats_steps_by_reference() {
        let mut fs = sample();
        let mut php = Finding::new("PHP outbound", Status::NotPq, "OpenSSL 3.0");
        php.fix = fs[1].fix.clone();
        fs.push(php);
        let r = {
            let mut r = Report::new("heal", fs, Coverage::default(), None, Default::default(), 0);
            r.version = "1";
            r
        };
        let html = render(
            &serde_json::to_value(&r).unwrap(),
            &Meta {
                heal: true,
                ..meta()
            },
        );
        assert!(html.find("id=\"plan\"").unwrap() < html.find("<main").unwrap());
        assert!(html.contains(
            "Same as <a class=\"underline underline-offset-2\" href=\"#step-1a\">step 1a</a>"
        ));
        assert!(html.contains("2 things to fix"));
    }

    #[test]
    fn empty_report_still_renders() {
        let html = page(vec![], "probe");
        assert!(html.contains("Nothing to report"));
        assert!(html.ends_with("</html>\n"));
    }

    #[test]
    fn stylesheet_is_compiled_and_safe_to_inline() {
        assert!(
            CSS.contains("tailwindcss"),
            "report.css is not Tailwind output"
        );
        assert!(!CSS.contains("</"));
        for class in [
            ".bg-pq",
            ".text-notpq-ink",
            ".from-brand-purple",
            ".md\\:grid-cols-",
        ] {
            assert!(CSS.contains(class), "{class} missing: rebuild report.css");
        }
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0).0, "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_765_000_000).1, "2025-12-06T05:46:40Z");
        assert_eq!(utc(951_782_400).0, "2000-02-29 00:00 UTC");
    }

    #[test]
    fn labels_show_in_the_header_escaped() {
        let mut v = serde_json::json!({"scope": "host", "findings": [], "labels": {"env": "prod", "team": "<b>x</b>"}});
        v["version"] = "0.12.0".into();
        let m = Meta {
            command: "pq-doctor scan".into(),
            host: Some("web-1".into()),
            footer: String::new(),
            heal: false,
            fleet: None,
        };
        let html = render(&v, &m);
        assert!(html.contains(">Labels</dt>"));
        assert!(html.contains("env=prod"));
        assert!(html.contains("team=&lt;b&gt;x&lt;/b&gt;"));
        assert!(!html.contains("<b>x</b>"));
        // No labels, no Labels field.
        let plain = render(&serde_json::json!({"scope": "host", "findings": []}), &m);
        assert!(!plain.contains(">Labels</dt>"));
    }

    #[test]
    fn fleet_page_has_assets_groups_and_escapes_names() {
        let evil = "<img src=x onerror=alert(1)>";
        let v = serde_json::json!({
            "scope": "fleet", "version": "9.9.9", "generated_at_unix": 1,
            "coverage": {"pq": 1, "partial": 0, "not_pq": 1, "unknown": 0, "total": 2, "percent": 50},
            "summary": {"group_by": "label:env", "fix_first": [{"check": "nginx", "assets": 1, "rows": 1}],
                "causes": [{"key": "check:nginx", "title": evil, "action": "Offer X25519MLKEM768", "assets": [evil],
                    "rows": [{"asset": evil, "id": "a/nginx:x", "layer": "nginx config", "status": "not_pq"}]}]},
            "findings": [
                {"id": "a/nginx:x", "asset": evil, "layer": "nginx config", "status": "not_pq", "detail": "", "check": "nginx"},
                {"id": "b/tls:y", "asset": "b", "layer": "tls y:443", "status": "pq", "detail": "", "check": "tls"}
            ],
            "assets": [
                {"asset": evil, "scope": "host", "os": "Linux", "group": "env=prod", "labels": {"env": "prod"}, "worst": "not_pq",
                 "counts": {"not_pq": 1}, "coverage": {"percent": 0}, "generated_at_unix": 1},
                {"asset": "b", "scope": "probe", "os": "", "group": "env not set", "worst": "pq", "counts": {}, "coverage": {"percent": 100}, "generated_at_unix": 1}
            ]
        });
        let m = Meta {
            command: "pq-doctor merge r/".into(),
            host: None,
            footer: String::new(),
            heal: false,
            fleet: Some(FleetMeta {
                group_by: "label:env".into(),
                groups: vec!["env=prod".into(), "env not set".into()],
            }),
        };
        let html = render(&v, &m);
        assert!(!html.contains(evil), "unescaped asset name");
        assert!(html.contains("1 of 2 assets need action."));
        assert!(html.contains(">Fix first</h2>"));
        assert!(html.contains("Offer X25519MLKEM768"));
        // The cause links to its row, which has the anchor.
        assert!(html.contains("href=\"#row-a/nginx:x\""));
        assert!(html.contains("id=\"row-a/nginx:x\""));
        assert!(html.contains("id=\"aq\""));
        assert_eq!(html.matches("data-asset=").count(), 2);
        assert!(html.contains("Fleet · 2 assets · 2 rows"));
        // Only rows that need action at first, with a way to show all.
        assert!(html.contains("data-chip=\"not_pq\" aria-pressed=\"true\""));
        assert!(html.contains("data-chip=\"pq\" aria-pressed=\"false\""));
        assert!(html.contains("id=\"allrows\""));
        // The worst asset first, and its name filters the rows.
        let first = html.find("data-goto=").unwrap();
        assert!(html[first..].starts_with("data-goto=\"&lt;img"));
        // Rows are under their group, named with their asset.
        assert!(html.contains(">env=prod<span"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt; · nginx config"));
        assert_eq!(html.matches("<script>").count(), 1);
    }

    #[test]
    fn the_command_shows_file_names() {
        assert_eq!(
            short_command(
                "pq-doctor merge /a/b/host.json reports/ --format html -o /tmp/x/fleet.html"
            ),
            "pq-doctor merge host.json reports --format html -o fleet.html"
        );
        assert_eq!(
            short_command("pq-doctor probe https://a.example/x --push=https://f/x --out=/a/b.json"),
            "pq-doctor probe https://a.example/x --push=https://f/x --out=b.json"
        );
    }
}
