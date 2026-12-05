//! Terminal output: aligned rows, a colored dot and a plain status word per
//! layer, details wrapped to the terminal width, and a summary line.
//!
//! No emoji and no box borders: their width differs between fonts and
//! terminals, which breaks alignment. Color is used only on a terminal, and
//! never when NO_COLOR is set or with `--color never`.

use std::io::IsTerminal;

use crate::report::{Finding, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub color: bool,
    pub width: usize,
}

impl Style {
    pub fn detect(choice: ColorChoice) -> Style {
        let tty = std::io::stdout().is_terminal();
        let color = match choice {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => {
                tty && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                    && std::env::var("TERM").map_or(true, |t| t != "dumb")
            }
        };
        let width = terminal_size::terminal_size()
            .map(|(w, _)| w.0 as usize)
            .or_else(|| std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok()))
            .unwrap_or(100)
            .clamp(60, 160);
        Style { color, width }
    }

    #[cfg(test)]
    pub fn plain(width: usize) -> Style {
        Style {
            color: false,
            width,
        }
    }

    fn paint(&self, s: &str, code: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn bold(&self, s: &str) -> String {
        self.paint(s, "1")
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint(s, "2")
    }
    pub fn code(&self, s: &str) -> String {
        self.paint(s, "36")
    }

    /// The status word, colored.
    pub fn status(&self, s: Status) -> String {
        self.paint(s.word(), status_color(s))
    }

    /// The status word padded to the widest word, so columns line up even
    /// with color codes around it.
    fn status_padded(&self, s: Status) -> String {
        let word = s.word();
        let pad = " ".repeat(STATUS_WIDTH - word.chars().count());
        format!("{}{pad}", self.paint(word, status_color(s)))
    }

    fn dot(&self, s: Status) -> String {
        if self.color {
            self.paint("●", status_color(s))
        } else {
            // Without color the dot carries no meaning; use a mark that does.
            match s {
                Status::Pq => "+",
                Status::Partial => "~",
                Status::NotPq => "x",
                Status::Unknown => "?",
            }
            .to_string()
        }
    }
}

const STATUS_WIDTH: usize = 12; // "post-quantum"

fn status_color(s: Status) -> &'static str {
    match s {
        Status::Pq => "32",
        Status::Partial => "33",
        Status::NotPq => "1;31",
        Status::Unknown => "35",
    }
}

/// Greedy word wrap. Words longer than `width` stay whole on their own line.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(10);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let needed = if cur.is_empty() {
            word.chars().count()
        } else {
            cur.chars().count() + 1 + word.chars().count()
        };
        if needed > width && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

/// The findings as aligned rows with a header and a summary line.
pub fn render(findings: &[Finding], scope: &str, with_detail: bool, st: &Style) -> String {
    let mut out = String::new();
    let n = findings.len();
    out.push_str(&format!(
        "{} {}\n\n",
        st.bold("pq-doctor"),
        st.dim(&format!(
            "· {scope} · {n} layer{} checked",
            if n == 1 { "" } else { "s" }
        ))
    ));
    let lw = findings
        .iter()
        .map(|f| f.layer.chars().count())
        .max()
        .unwrap_or(0);
    // "  ● " + layer + "  " + status + "  "
    let detail_col = 4 + lw + 2 + STATUS_WIDTH + 2;
    let room = st.width.saturating_sub(detail_col);
    for f in findings {
        let layer_pad = " ".repeat(lw - f.layer.chars().count());
        let beside = with_detail && !f.detail.is_empty() && room >= 30;
        out.push_str(&format!(
            "  {} {}{layer_pad}  {}",
            st.dot(f.status),
            f.layer,
            if beside {
                st.status_padded(f.status)
            } else {
                st.status(f.status)
            }
        ));
        if !with_detail || f.detail.is_empty() {
            out.push('\n');
            continue;
        }
        if room >= 30 {
            // Detail beside the row, continuation lines under it.
            for (i, line) in wrap(&f.detail, room).iter().enumerate() {
                if i == 0 {
                    out.push_str(&format!("  {}\n", st.dim(line)));
                } else {
                    out.push_str(&format!("{}{}\n", " ".repeat(detail_col), st.dim(line)));
                }
            }
        } else {
            // Narrow terminal: detail on its own lines, under the layer.
            out.push('\n');
            for line in wrap(&f.detail, st.width.saturating_sub(6)) {
                out.push_str(&format!("      {}\n", st.dim(&line)));
            }
        }
    }
    out.push('\n');
    out.push_str(&format!("  {}\n", summary(findings, st)));
    out
}

/// Dim, wrapped lines indented by two spaces (footers and hints).
pub fn note(text: &str, st: &Style) -> String {
    wrap(text, st.width.saturating_sub(2))
        .iter()
        .map(|l| format!("  {}\n", st.dim(l)))
        .collect()
}

/// "5 post-quantum · 2 not PQ", counting only statuses that occur.
pub fn summary(findings: &[Finding], st: &Style) -> String {
    let parts: Vec<String> = [Status::Pq, Status::Partial, Status::NotPq, Status::Unknown]
        .into_iter()
        .filter_map(|s| {
            let c = findings.iter().filter(|f| f.status == s).count();
            (c > 0).then(|| format!("{c} {}", st.status(s)))
        })
        .collect();
    if parts.is_empty() {
        st.dim("nothing found to check")
    } else {
        parts.join(&st.dim(" · "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows() -> Vec<Finding> {
        vec![
            Finding::new(
                "System OpenSSL",
                Status::Pq,
                "OpenSSL 3.5.10 offers X25519MLKEM768 by default",
            ),
            Finding::new(
                "nginx config",
                Status::NotPq,
                "ssl_ecdh_curve pins classical groups (prime256v1); add X25519MLKEM768",
            ),
            Finding::new(
                "Tailscale",
                Status::Partial,
                "WireGuard data plane is not PQ",
            ),
        ]
    }

    #[test]
    fn status_column_lines_up() {
        let out = render(&rows(), "host", true, &Style::plain(120));
        // Every status word starts in the same column.
        let starts: Vec<usize> = out
            .lines()
            .filter(|l| !l.contains('·'))
            .filter_map(|l| {
                ["post-quantum", "not PQ", "partial"]
                    .iter()
                    .filter_map(|w| l.find(w))
                    .min()
            })
            .collect();
        assert_eq!(starts.len(), 3, "{out}");
        assert!(starts.windows(2).all(|w| w[0] == w[1]), "{out}");
    }

    #[test]
    fn wraps_long_detail_within_width() {
        let out = render(&rows(), "host", true, &Style::plain(70));
        assert!(out.lines().all(|l| l.chars().count() <= 70), "{out}");
    }

    #[test]
    fn narrow_terminal_puts_detail_below() {
        let out = render(&rows(), "host", true, &Style::plain(60));
        assert!(out.contains("\n      OpenSSL 3.5.10"), "{out}");
    }

    #[test]
    fn plain_output_has_no_escape_codes_and_has_marks() {
        let out = render(&rows(), "probe", false, &Style::plain(100));
        assert!(!out.contains('\x1b'));
        assert!(out.contains("  + System OpenSSL") && out.contains("  x nginx config"));
        assert!(
            out.contains("1 post-quantum · 1 partial · 1 not PQ"),
            "{out}"
        );
    }

    #[test]
    fn color_output_is_colored() {
        let st = Style {
            color: true,
            width: 100,
        };
        let out = render(&rows(), "host", true, &st);
        assert!(out.contains("\x1b[32mpost-quantum"));
        assert!(out.contains("\x1b[1;31mnot PQ"));
    }

    #[test]
    fn wrap_basics() {
        assert_eq!(wrap("aaaa bbbb cccc", 10), ["aaaa bbbb", "cccc"]);
        assert_eq!(wrap("", 10), [""]);
        assert_eq!(
            wrap("averyveryverylongword x", 10),
            ["averyveryverylongword", "x"]
        );
    }
}
