//! Terminal output: aligned rows, a colored dot and a plain status word per
//! layer, details wrapped to the terminal width, and a summary line.
//!
//! No emoji: their width differs between fonts and terminals, which breaks
//! alignment. Color, and the gradient wordmark, appear only on a terminal,
//! never when NO_COLOR is set or with `--color never`. `--style boxed` draws
//! a bordered table with comfy-table instead of plain rows.

use std::io::IsTerminal;

use crate::report::{Finding, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Layout {
    /// Aligned rows, no borders (the default).
    Plain,
    /// A table with rounded borders.
    Boxed,
}

#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub color: bool,
    /// 24-bit color; otherwise the 256-color palette is used.
    pub truecolor: bool,
    pub width: usize,
    pub layout: Layout,
    /// Expand summary rows into their items (`--verbose`).
    pub verbose: bool,
}

impl Style {
    pub fn detect(choice: ColorChoice, layout: Layout) -> Style {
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
        let truecolor = std::env::var("COLORTERM").is_ok_and(|v| v == "truecolor" || v == "24bit")
            || std::env::var("TERM_PROGRAM").is_ok_and(|v| {
                matches!(
                    v.as_str(),
                    "iTerm.app" | "WezTerm" | "vscode" | "ghostty" | "WarpTerminal"
                )
            });
        Style {
            color,
            truecolor,
            width,
            layout,
            verbose: false,
        }
    }

    #[cfg(test)]
    pub fn plain(width: usize) -> Style {
        Style {
            color: false,
            truecolor: false,
            width,
            layout: Layout::Plain,
            verbose: false,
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

    /// The status word, colored. "post-quantum" puts the weight on
    /// "quantum".
    pub fn status(&self, s: Status) -> String {
        if self.color && s == Status::Pq {
            format!(
                "{}{}",
                self.paint("post-", "32"),
                self.paint("quantum", "1;32")
            )
        } else {
            self.paint(s.word(), status_color(s))
        }
    }

    /// The status word padded to the widest word, so columns line up even
    /// with color codes around it.
    fn status_padded(&self, s: Status) -> String {
        let pad = " ".repeat(STATUS_WIDTH - s.word().chars().count());
        format!("{}{pad}", self.status(s))
    }

    /// Text in the purple-to-teal brand gradient at `t` (0 to 1).
    fn gradient(&self, text: &str, t: f32) -> String {
        if !self.color {
            return text.to_string();
        }
        let (a, b) = (
            (149.0f32, 117.0f32, 205.0f32),
            (38.0f32, 198.0f32, 218.0f32),
        );
        let mix = |x: f32, y: f32| (x + (y - x) * t.clamp(0.0, 1.0)).round() as u8;
        let (r, g, bl) = (mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2));
        let code = if self.truecolor {
            format!("1;38;2;{r};{g};{bl}")
        } else {
            let c = |v: u8| (u16::from(v) * 5 + 127) / 255;
            format!("1;38;5;{}", 16 + 36 * c(r) + 6 * c(g) + c(bl))
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    /// The "pq" wordmark in the brand gradient, with title, tagline and a
    /// subtitle beside it. Shown above results, `--help` and `--version`.
    pub fn banner(&self, subtitle: &str) -> String {
        let width = MARK[0].chars().count();
        let paint_row = |row: &str| -> String {
            row.chars()
                .enumerate()
                .map(|(i, ch)| {
                    if ch == ' ' {
                        " ".to_string()
                    } else {
                        self.gradient(&ch.to_string(), i as f32 / (width - 1) as f32)
                    }
                })
                .collect()
        };
        let title = format!(
            "{}  {}",
            self.bold("pq-doctor"),
            self.dim(env!("CARGO_PKG_VERSION"))
        );
        let tagline = format!(
            "{}{} {}",
            self.dim("post-"),
            self.gradient("QUANTUM", 1.0),
            self.dim("readiness, layer by layer")
        );
        format!(
            "  {}   {title}\n  {}   {tagline}\n  {}   {}\n",
            paint_row(MARK[0]),
            paint_row(MARK[1]),
            paint_row(MARK[2]),
            self.dim(subtitle)
        )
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
                Status::Info => "i",
            }
            .to_string()
        }
    }
}

const STATUS_WIDTH: usize = 12; // "post-quantum"

/// The wordmark: "p" and "q" in half-block letters.
pub const MARK: [&str; 3] = ["█▀▀▄ ▄▀▀█", "█▄▄▀ ▀▄▄█", "█       █"];

fn status_color(s: Status) -> &'static str {
    match s {
        Status::Pq => "32",
        Status::Partial => "33",
        Status::NotPq => "1;31",
        Status::Unknown => "35",
        Status::Info => "36",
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
    let sub = format!(
        "{scope} · {n} layer{} checked",
        if n == 1 { "" } else { "s" }
    );
    if st.color {
        out.push_str(&st.banner(&sub));
        out.push('\n');
    } else {
        out.push_str(&format!(
            "{} {}\n\n",
            st.bold("pq-doctor"),
            st.dim(&format!("· {sub}"))
        ));
    }
    if st.layout == Layout::Boxed {
        out.push_str(&boxed(findings, with_detail, st));
        out.push('\n');
        out.push_str(&format!("  {}\n", summary(findings, st)));
        return out;
    }
    let rows = expand(findings, st.verbose);
    let lw = rows
        .iter()
        .map(|r| r.layer.chars().count())
        .max()
        .unwrap_or(0);
    // "  ● " + layer + "  " + status + "  "
    let detail_col = 4 + lw + 2 + STATUS_WIDTH + 2;
    let room = st.width.saturating_sub(detail_col);
    for f in &rows {
        let layer_pad = " ".repeat(lw - f.layer.chars().count());
        let beside = with_detail && !f.detail.is_empty() && room >= 30;
        let mark = match (f.sub, f.status) {
            (false, Some(s)) => st.dot(s),
            _ => " ".into(),
        };
        let status = match f.status {
            Some(s) if beside => st.status_padded(s),
            Some(s) => st.status(s),
            None if beside => " ".repeat(STATUS_WIDTH),
            None => String::new(),
        };
        let layer = if f.sub {
            st.dim(&f.layer)
        } else {
            f.layer.clone()
        };
        out.push_str(&format!("  {mark} {layer}{layer_pad}  {status}"));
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

/// A line of the table: a finding, or (with `--verbose`) one of its items.
struct Row {
    layer: String,
    status: Option<Status>,
    detail: String,
    sub: bool,
}

fn expand(findings: &[Finding], verbose: bool) -> Vec<Row> {
    let mut rows = Vec::new();
    for f in findings {
        // Expanded, the summary keeps only its headline ("3 of 12 installed
        // versions PQ"): the item rows below carry the rest.
        let detail = if verbose && !f.items.is_empty() {
            f.detail.split("; ").next().unwrap_or(&f.detail).to_string()
        } else {
            f.detail.clone()
        };
        rows.push(Row {
            layer: f.layer.clone(),
            status: Some(f.status),
            detail,
            sub: false,
        });
        if verbose {
            for i in &f.items {
                rows.push(Row {
                    layer: format!("  └ {}", i.name),
                    status: i.status,
                    detail: i.detail.clone(),
                    sub: true,
                });
            }
        }
    }
    rows
}

/// The hint under the table when some rows can be expanded.
pub fn verbose_hint(findings: &[Finding], st: &Style) -> Option<String> {
    let n: usize = findings.iter().map(|f| f.items.len()).sum();
    (!st.verbose && n > 0).then(|| {
        let rows: Vec<&str> = findings
            .iter()
            .filter(|f| !f.items.is_empty())
            .map(|f| f.layer.as_str())
            .collect();
        format!(
            "Add -v to list the {n} items behind {}.",
            if rows.len() == 1 {
                rows[0].to_string()
            } else {
                format!("{} rows", rows.len())
            }
        )
    })
}

/// The header above `pq-doctor heal`: the logo on a color terminal, like the
/// audit, or one plain line otherwise.
pub fn heal_header(findings: &[Finding], st: &Style) -> String {
    let n = findings.len();
    let sub = format!("heal · {n} layer{} checked", if n == 1 { "" } else { "s" });
    if st.color {
        format!("{}\n", st.banner(&sub))
    } else {
        format!(
            "{} {}\n\n",
            st.bold("pq-doctor"),
            st.dim(&format!("· {sub}"))
        )
    }
}

/// Dim, wrapped lines indented by two spaces (footers and hints).
pub fn note(text: &str, st: &Style) -> String {
    wrap(text, st.width.saturating_sub(2))
        .iter()
        .map(|l| format!("  {}\n", st.dim(l)))
        .collect()
}

/// The findings as a table with rounded borders (`--style boxed`).
fn boxed(findings: &[Finding], with_detail: bool, st: &Style) -> String {
    use comfy_table::presets::UTF8_FULL_CONDENSED;
    use comfy_table::{
        modifiers::UTF8_ROUND_CORNERS, Attribute, Cell, Color, ContentArrangement, Table,
    };
    let mut t = Table::new();
    t.load_preset(UTF8_FULL_CONDENSED)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_width(st.width.saturating_sub(2) as u16);
    if st.color {
        t.enforce_styling();
    } else {
        t.force_no_tty();
    }
    let mut header = vec![
        Cell::new("Layer").add_attribute(Attribute::Bold),
        Cell::new("Status").add_attribute(Attribute::Bold),
    ];
    if with_detail {
        header.push(Cell::new("Detail").add_attribute(Attribute::Bold));
    }
    t.set_header(header);
    for f in expand(findings, st.verbose) {
        let status = match f.status {
            Some(s) => {
                let color = match s {
                    Status::Pq => Color::Green,
                    Status::Partial => Color::Yellow,
                    Status::NotPq => Color::Red,
                    Status::Unknown => Color::Magenta,
                    Status::Info => Color::Cyan,
                };
                let c = Cell::new(s.word()).fg(color);
                if f.sub {
                    c
                } else {
                    c.add_attribute(Attribute::Bold)
                }
            }
            None => Cell::new(""),
        };
        let layer = if f.sub {
            Cell::new(&f.layer).add_attribute(Attribute::Dim)
        } else {
            Cell::new(&f.layer)
        };
        let mut row = vec![layer, status];
        if with_detail {
            row.push(Cell::new(&f.detail));
        }
        t.add_row(row);
    }
    t.to_string().lines().map(|l| format!("  {l}\n")).collect()
}

/// "5 post-quantum · 2 not PQ", counting only statuses that occur.
pub fn summary(findings: &[Finding], st: &Style) -> String {
    let parts: Vec<String> = [
        Status::Pq,
        Status::Partial,
        Status::NotPq,
        Status::Unknown,
        Status::Info,
    ]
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
            truecolor: false,
            width: 100,
            layout: Layout::Plain,
            verbose: false,
        };
        let out = render(&rows(), "host", true, &st);
        assert!(
            out.contains("\x1b[32mpost-\x1b[0m\x1b[1;32mquantum"),
            "{out}"
        );
        assert!(out.contains("pq-doctor"));
        assert!(out.contains("\x1b[1;31mnot PQ"));
    }

    #[test]
    fn boxed_layout_fits_and_has_borders() {
        let st = Style {
            layout: Layout::Boxed,
            ..Style::plain(90)
        };
        let out = render(&rows(), "host", true, &st);
        assert!(out.contains('╭') && out.contains('╯'), "{out}");
        assert!(out.lines().all(|l| l.chars().count() <= 90), "{out}");
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn heal_has_a_header() {
        let plain = heal_header(&rows(), &Style::plain(80));
        assert!(
            plain.starts_with("pq-doctor · heal · 3 layers checked"),
            "{plain}"
        );
        let st = Style {
            color: true,
            ..Style::plain(80)
        };
        assert!(heal_header(&rows(), &st)
            .contains(MARK[0].split(' ').next().unwrap().chars().next().unwrap()));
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
