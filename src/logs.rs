//! Delivered PQ: count which key-exchange group real connections negotiated,
//! from web-server access logs that record it (nginx `$ssl_curve`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

pub const NGINX_HINT: &str = "Add $ssl_curve to an nginx log_format, e.g.\n  \
log_format pq '$remote_addr [$time_local] \"$request\" $status $ssl_protocol $ssl_curve';\n  \
access_log /var/log/nginx/pq.log pq;\nthen run: pq-doctor logs /var/log/nginx/pq.log";

/// Group names (and the hex codepoints nginx prints for groups its OpenSSL
/// cannot name) mapped to (canonical name, is_pq).
fn classify(token: &str) -> Option<(&'static str, bool)> {
    let t = token.to_ascii_lowercase();
    Some(match t.as_str() {
        "x25519mlkem768" | "0x11ec" => ("X25519MLKEM768", true),
        "secp256r1mlkem768" | "0x11eb" => ("SecP256r1MLKEM768", true),
        "secp384r1mlkem1024" | "0x11ed" => ("SecP384r1MLKEM1024", true),
        "mlkem768" | "0x0201" => ("MLKEM768", true),
        "mlkem1024" | "0x0202" => ("MLKEM1024", true),
        "x25519kyber768draft00" | "0x6399" => ("X25519Kyber768Draft00", true),
        "x25519" => ("X25519", false),
        "x448" => ("X448", false),
        "prime256v1" | "secp256r1" | "p-256" => ("P-256", false),
        "secp384r1" | "p-384" => ("P-384", false),
        "secp521r1" | "p-521" => ("P-521", false),
        _ => return None,
    })
}

#[derive(Debug, Default, Serialize)]
pub struct LogStats {
    pub lines: u64,
    pub with_group: u64,
    pub pq: u64,
    pub groups: BTreeMap<String, u64>,
}

impl LogStats {
    /// Coverage by connection: post-quantum handshakes out of those that
    /// logged a group.
    pub fn coverage(&self) -> crate::report::Coverage {
        crate::report::Coverage::new(self.pq, 0, self.with_group - self.pq, 0)
    }

    pub fn pq_percent(&self) -> Option<f64> {
        (self.with_group > 0).then_some(self.pq as f64 * 100.0 / self.with_group as f64)
    }

    pub fn add_line(&mut self, line: &str) {
        self.lines += 1;
        let hit = line
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '=' | '[' | ']' | '|')
            })
            .filter(|t| !t.is_empty())
            .find_map(classify);
        if let Some((name, pq)) = hit {
            self.with_group += 1;
            if pq {
                self.pq += 1;
            }
            *self.groups.entry(name.to_string()).or_default() += 1;
        }
    }
}

pub fn scan(paths: &[impl AsRef<Path>]) -> Result<LogStats> {
    let mut stats = LogStats::default();
    for p in paths {
        let p = p.as_ref();
        let f = std::fs::File::open(p).with_context(|| format!("opening {}", p.display()))?;
        for line in BufReader::new(f).split(b'\n') {
            let line = line?;
            stats.add_line(&String::from_utf8_lossy(&line));
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_groups() {
        let mut s = LogStats::default();
        for l in [
            r#"1.2.3.4 [05/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 TLSv1.3 X25519MLKEM768"#,
            r#"1.2.3.4 [05/Dec/2026:10:00:01 +0000] "GET / HTTP/2.0" 200 TLSv1.3 x25519"#,
            r#"1.2.3.4 [05/Dec/2026:10:00:02 +0000] "GET / HTTP/1.1" 200 TLSv1.2 prime256v1"#,
            r#"1.2.3.4 [05/Dec/2026:10:00:03 +0000] "GET / HTTP/2.0" 200 TLSv1.3 0x11ec"#,
            r#"1.2.3.4 [05/Dec/2026:10:00:04 +0000] "GET / HTTP/1.1" 301 - -"#,
        ] {
            s.add_line(l);
        }
        assert_eq!(s.lines, 5);
        assert_eq!(s.with_group, 4);
        assert_eq!(s.pq, 2);
        assert_eq!(s.groups["X25519MLKEM768"], 2);
        assert_eq!(s.pq_percent(), Some(50.0));
        let c = s.coverage();
        assert_eq!((c.pq, c.not_pq, c.total, c.percent), (2, 2, 4, Some(50)));
    }

    #[test]
    fn no_groups_means_no_percent() {
        let mut s = LogStats::default();
        s.add_line("plain combined log line without curve");
        assert_eq!(s.pq_percent(), None);
        assert_eq!(s.coverage().percent, None);
    }
}
