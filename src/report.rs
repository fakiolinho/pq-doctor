//! Findings and how they are printed.

use serde::{Deserialize, Serialize};

use crate::heal::Remedy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Post-quantum key agreement is offered or was negotiated.
    Pq,
    /// Some of the path is post-quantum, some is not.
    Partial,
    /// Classical only.
    NotPq,
    /// Present, but pq-doctor could not tell.
    Unknown,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pq => "✅ Post-quantum",
            Status::Partial => "🟡 Partial",
            Status::NotPq => "❌ Not PQ",
            Status::Unknown => "❔ Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub layer: String,
    pub status: Status,
    pub detail: String,
    /// Which check produced this row (`nginx`, `postgres`, `outbound-php`, ...).
    /// `heal` picks its remedy from this.
    #[serde(default)]
    pub check: String,
    /// How to fix it, for rows that aren't post-quantum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<Remedy>,
}

impl Finding {
    pub fn new(layer: impl Into<String>, status: Status, detail: impl Into<String>) -> Self {
        let layer = layer.into();
        let check = check_for_layer(&layer).to_string();
        Finding {
            layer,
            status,
            detail: detail.into(),
            check,
            fix: None,
        }
    }

    pub fn with_check(mut self, check: impl Into<String>) -> Self {
        self.check = check.into();
        self
    }
}

/// The check id for the host audit's fixed row labels and `probe` labels.
/// Kubernetes rows set theirs explicitly.
pub fn check_for_layer(layer: &str) -> &'static str {
    const PREFIXES: &[(&str, &str)] = &[
        ("System OpenSSL", "system-openssl"),
        ("HTTPS on this box", "https-local"),
        ("nginx config", "nginx"),
        ("SSH server", "ssh-server"),
        ("SSH client", "ssh-client"),
        ("curl outbound", "outbound-curl"),
        ("PHP outbound", "outbound-php"),
        ("Node.js outbound", "outbound-node"),
        ("Python outbound", "outbound-python"),
        ("Ruby outbound", "outbound-ruby"),
        ("Java", "java"),
        ("cloudflared", "cloudflared"),
        ("Tailscale", "tailscale"),
        ("PostgreSQL", "postgres"),
        ("MySQL", "mysql"),
        ("Redis", "redis"),
        ("SMTP", "smtp"),
        ("tls ", "tls"),
        ("ssh ", "ssh"),
        ("postgres ", "postgres"),
        ("smtp ", "smtp"),
        ("redis ", "redis"),
        ("mysql ", "mysql"),
        ("ingress ", "ingress"),
    ];
    PREFIXES
        .iter()
        .find(|(p, _)| layer.starts_with(p))
        .map(|(_, c)| *c)
        .unwrap_or("tls")
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub generated_at_unix: u64,
    pub scope: String,
    pub findings: Vec<Finding>,
}

/// Terminal columns a string occupies. Good enough for the symbols we print:
/// emoji and other wide symbols take two columns, everything else one.
pub fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if cp >= 0x1F000 || matches!(c, '✅' | '❌' | '❔') {
                2
            } else {
                1
            }
        })
        .sum()
}

fn pad(s: &str, width: usize) -> String {
    let w = display_width(s);
    format!("{s}{}", " ".repeat(width.saturating_sub(w)))
}

/// Box-drawn table: Layer | Status | Detail.
pub fn render_table(findings: &[Finding], with_detail: bool) -> String {
    let mut headers = vec!["Layer", "Status"];
    if with_detail {
        headers.push("Detail");
    }
    let rows: Vec<Vec<&str>> = findings
        .iter()
        .map(|f| {
            let mut r = vec![f.layer.as_str(), f.status.label()];
            if with_detail {
                r.push(f.detail.as_str());
            }
            r
        })
        .collect();

    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for r in &rows {
        for (i, cell) in r.iter().enumerate() {
            widths[i] = widths[i].max(display_width(cell));
        }
    }

    let line = |l: &str, m: &str, r: &str| {
        let segs: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
        format!("{l}{}{r}\n", segs.join(m))
    };
    let row = |cells: &[&str]| {
        let segs: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!(" {} ", pad(c, *w)))
            .collect();
        format!("│{}│\n", segs.join("│"))
    };

    let mut out = String::new();
    out.push_str(&line("┌", "┬", "┐"));
    out.push_str(&row(&headers));
    out.push_str(&line("├", "┼", "┤"));
    for r in &rows {
        out.push_str(&row(r));
    }
    out.push_str(&line("└", "┴", "┘"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_aligns_wide_symbols() {
        let t = render_table(
            &[
                Finding::new("SSH server", Status::Pq, "x"),
                Finding::new("Tailscale", Status::Partial, "y"),
            ],
            false,
        );
        let widths: Vec<usize> = t.lines().map(display_width).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]), "{t}");
    }
}
