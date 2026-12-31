//! Terminal output: aligned rows, a colored dot and a plain status word per
//! layer, details wrapped to the terminal width, and a summary line.
//!
//! No emoji: their width differs between fonts and terminals, which breaks
//! alignment. Color, and the gradient wordmark, appear only on a terminal,
//! never when NO_COLOR is set or with `--color never`. `--style boxed` draws
//! a bordered table with comfy-table instead of plain rows.

use std::io::IsTerminal;

use crate::report::{self, Coverage, Finding, Status};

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
        Style::detect_with(choice, layout, std::io::stdout().is_terminal())
    }

    /// Like [`Style::detect`], but color decisions follow stderr. Used by
    /// `code --diff`, whose notes go to stderr while stdout stays a patch.
    pub fn detect_stderr(choice: ColorChoice, layout: Layout) -> Style {
        Style::detect_with(choice, layout, std::io::stderr().is_terminal())
    }

    fn detect_with(choice: ColorChoice, layout: Layout, tty: bool) -> Style {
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
    pub fn diff_removed(&self, s: &str) -> String {
        self.paint(s, "31")
    }
    pub fn diff_added(&self, s: &str) -> String {
        self.paint(s, "32")
    }
    pub fn diff_hunk(&self, s: &str) -> String {
        self.paint(s, "36")
    }
    /// A passing verdict, in the PQ-ready green.
    pub fn good(&self, s: &str) -> String {
        self.paint(s, "1;32")
    }
    /// A failing verdict, in the not-PQ red.
    pub fn bad(&self, s: &str) -> String {
        self.paint(s, "1;31")
    }

    /// The status label, colored. "PQ ready" puts the weight on "PQ".
    pub fn status(&self, s: Status) -> String {
        if self.color && s == Status::Pq {
            format!("{}{}", self.paint("PQ", "1;32"), self.paint(" ready", "32"))
        } else {
            self.paint(s.word(), status_color(s))
        }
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

/// The widest status label: "not PQ ready" ("partly ready" is as wide).
const STATUS_WIDTH: usize = Status::NotPq.word().len();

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

/// Characters a terminal shows: colour codes (`ESC [ ... m`) take no room.
fn visible(s: &str) -> usize {
    let mut n = 0;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            esc = c != 'm';
        } else if c == '\x1b' {
            esc = true;
        } else {
            n += 1;
        }
    }
    n
}

/// Greedy word wrap. Words longer than `width` stay whole on their own line.
/// Colour codes don't count towards the width.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(10);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let needed = if cur.is_empty() {
            visible(word)
        } else {
            visible(&cur) + 1 + visible(word)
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

/// Scopes whose table opens with a verdict block: the ones where every row
/// is a thing to fix (not `logs`, `pcap` or `app`, which describe traffic or
/// a package).
fn has_verdict(scope: &str) -> bool {
    matches!(
        scope,
        "host" | "probe" | "signatures" | "k8s" | "docker" | "audit"
    )
}

/// The mark after an inferred verdict, explained under the table.
const INFERRED_MARK: &str = "*";

/// The subtitle under the banner: `<scope> · N rows checked`.
pub fn subtitle(scope: &str, n: usize) -> String {
    let mut sub = format!("{scope} · {n} row{} checked", if n == 1 { "" } else { "s" });
    let p = crate::profile::current();
    if p != crate::profile::Profile::Pq {
        sub.push_str(&format!(" · {} profile", p.title()));
    }
    if p == crate::profile::Profile::Nist {
        sub.push_str(&format!(" · as of {}", crate::nist::current_as_of()));
    }
    sub
}

/// The logo banner, colored on a color terminal and monochrome otherwise.
/// Always shown so CI logs and piped reports still carry the pq-doctor mark.
pub fn header(sub: &str, st: &Style) -> String {
    let mut out = st.banner(sub);
    out.push('\n');
    out
}

/// The findings as aligned rows with a header, a verdict block and a
/// summary line. The host audit (`scope == "host"`) is grouped into
/// sections, classical rows first in each; `--brief` (`!with_detail`) keeps
/// the plain list in scan order.
pub fn render(findings: &[Finding], scope: &str, with_detail: bool, st: &Style) -> String {
    render_with(findings, scope, with_detail, st, true)
}

/// Like [`render`] but without the logo header, for callers that printed it
/// first (for example `code --write`, whose notes go to stderr before the
/// table).
pub fn render_without_header(
    findings: &[Finding],
    scope: &str,
    with_detail: bool,
    st: &Style,
) -> String {
    render_with(findings, scope, with_detail, st, false)
}

fn render_with(
    findings: &[Finding],
    scope: &str,
    with_detail: bool,
    st: &Style,
    show_header: bool,
) -> String {
    let mut out = String::new();
    let n = findings.len();
    if show_header {
        out.push_str(&header(&subtitle(scope, n), st));
    }
    if let Some(warning) = crate::nist::catalog_warning() {
        out.push_str(&format!("  {}\n\n", st.bold(&warning)));
    }
    let grouping = with_detail && scope == "host";
    if with_detail && has_verdict(scope) {
        out.push_str(&verdict(findings, grouping, st));
        out.push('\n');
    }
    let lines = layout(findings, grouping, st.verbose, with_detail);
    let marks = with_detail
        && lines
            .iter()
            .any(|l| matches!(l, Line::Row(r) if r.inferred));
    if st.layout == Layout::Boxed {
        out.push_str(&boxed(&lines, with_detail, marks, st));
    } else {
        out.push_str(&plain(&lines, with_detail, marks, st));
    }
    out.push('\n');
    let mut tally = summary(findings, st);
    // The verdict block already gives coverage; `logs` rows are groups,
    // and its share row is the coverage (by connection).
    if !(with_detail && has_verdict(scope)) && scope != "logs" {
        if let Some(c) = coverage_with_info(
            &Coverage::of(findings),
            findings
                .iter()
                .filter(|f| f.status == Status::Unknown)
                .count() as u64,
            findings.iter().filter(|f| f.status == Status::Info).count() as u64,
            st,
        ) {
            tally.push_str(&format!("{}{c}", st.dim(" · ")));
        }
    }
    out.push_str(&format!("  {tally}\n"));
    if marks {
        out.push_str(&format!(
            "  {}\n",
            st.dim(&format!(
                "{INFERRED_MARK} inferred from a version number, not seen in a handshake"
            ))
        ));
    }
    out
}

/// "17 of 31 judged rows PQ ready (54%)", the status label coloured; None
/// when no row has a verdict.
pub fn coverage_text(c: &Coverage, st: &Style) -> Option<String> {
    let p = c.percent?;
    Some(format!(
        "{} of {} judged row{} {} ({p}%)",
        c.pq,
        c.total,
        if c.total == 1 { "" } else { "s" },
        st.status(Status::Pq)
    ))
}

/// Coverage with the unknown and info rows left out of the denominator.
pub fn coverage_with_info(c: &Coverage, unknown: u64, info: u64, st: &Style) -> Option<String> {
    let mut text = coverage_text(c, st)?;
    if unknown > 0 {
        text.push_str(&format!(
            "; {unknown} row{} could not be tested",
            if unknown == 1 { "" } else { "s" }
        ));
    }
    if info > 0 {
        text.push_str(&format!(
            "; {info} info row{} not judged",
            if info == 1 { "" } else { "s" }
        ));
    }
    Some(text)
}

/// The overall picture in a line or two, above the table: coverage, what
/// needs action, and what to fix first.
pub fn verdict(findings: &[Finding], by_section: bool, st: &Style) -> String {
    let label = match crate::profile::current() {
        crate::profile::Profile::Pq => "Verdict:".to_string(),
        p => format!("Verdict ({}):", p.title()),
    };
    let cov = Coverage::of(findings);
    let (not, partial) = (cov.not_pq, cov.partial);
    let todo = report::needs_action(findings, by_section);
    let info_rows = findings.iter().filter(|f| f.status == Status::Info).count() as u64;
    let unknown_rows = findings
        .iter()
        .filter(|f| f.status == Status::Unknown)
        .count() as u64;
    let first = match cov.percent {
        None => {
            let mut parts = Vec::new();
            if unknown_rows > 0 {
                parts.push(format!(
                    "{unknown_rows} row{} could not be tested",
                    if unknown_rows == 1 { "" } else { "s" }
                ));
            }
            if info_rows > 0 {
                parts.push(format!(
                    "{info_rows} info row{} not judged",
                    if info_rows == 1 { "" } else { "s" }
                ));
            }
            if parts.is_empty() {
                format!(
                    "{} nothing to judge: no row has a post-quantum verdict.",
                    st.bold(&label)
                )
            } else {
                format!("{} nothing judged. {}.", st.bold(&label), parts.join("; "))
            }
        }
        Some(p) if todo.is_empty() => {
            let mut t = format!(
                "{} key exchange is PQ ready on {} of {} judged row{} ({p}%)",
                st.bold(&label),
                cov.pq,
                cov.total,
                if cov.total == 1 { "" } else { "s" }
            );
            if unknown_rows > 0 {
                t.push_str(&format!(
                    "; {unknown_rows} row{} could not be tested",
                    if unknown_rows == 1 { "" } else { "s" }
                ));
            }
            if info_rows > 0 {
                t.push_str(&format!(
                    "; {info_rows} info row{} not judged",
                    if info_rows == 1 { "" } else { "s" }
                ));
            }
            t.push('.');
            let exposure = crate::exposure::build(findings);
            let classical_rows = exposure.as_ref().map_or(0, |x| {
                let mut rows = std::collections::BTreeSet::new();
                for u in &x.signatures {
                    rows.extend(u.rows.iter().cloned());
                }
                rows.len()
            });
            if classical_rows > 0 {
                t.push_str(&format!(
                    " Certificates and signatures are classical on {} of {}; see Classical public-key exposure.",
                    classical_rows, cov.total
                ));
            }
            t
        }
        Some(_) => {
            let mut parts = Vec::new();
            if not > 0 {
                parts.push(format!("{not} {}", st.status(Status::NotPq)));
            }
            if partial > 0 {
                parts.push(format!("{partial} {}", st.status(Status::Partial)));
            }
            let cov_text =
                coverage_with_info(&cov, unknown_rows, info_rows, st).unwrap_or_default();
            let mut t = format!(
                "{} key exchange: {cov_text}; {} need{} action ({})",
                st.bold(&label),
                todo.len(),
                if todo.len() == 1 { "s" } else { "" },
                parts.join(", ")
            );
            t.push('.');
            t
        }
    };
    let first = if crate::profile::current() == crate::profile::Profile::Nist {
        format!("{first} {}", crate::nist::closing_line(findings))
    } else {
        first
    };
    let mut out = String::new();
    for (i, line) in wrap(&first, st.width.saturating_sub(4)).iter().enumerate() {
        out.push_str(if i == 0 { "  " } else { "    " });
        out.push_str(line);
        out.push('\n');
    }
    if !todo.is_empty() {
        const SHOWN: usize = 4;
        let names: Vec<&str> = todo.iter().take(SHOWN).map(|f| f.layer.as_str()).collect();
        let more = todo.len().saturating_sub(SHOWN);
        let text = format!(
            "Fix first: {}{}",
            names.join(", "),
            if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            }
        );
        for line in wrap(&text, st.width.saturating_sub(4)) {
            out.push_str(&format!("  {line}\n"));
        }
    }
    out
}

/// A line of the table: a section heading, a finding, or (with
/// `--verbose`) one of its items.
enum Line {
    Heading(&'static str),
    Row(Row),
}

struct Row {
    layer: String,
    status: Option<Status>,
    nist: Option<String>,
    detail: String,
    sub: bool,
    inferred: bool,
}

fn nist_cell(f: &Finding) -> Option<String> {
    if crate::profile::current() != crate::profile::Profile::Nist {
        return None;
    }
    f.nist.as_ref().map(crate::nist::short_label)
}

/// The table's lines: grouped by section (headings, classical rows first),
/// or in scan order.
fn layout(findings: &[Finding], grouping: bool, verbose: bool, with_detail: bool) -> Vec<Line> {
    if !grouping {
        let all: Vec<&Finding> = findings.iter().collect();
        return expand(&all, verbose, with_detail)
            .into_iter()
            .map(Line::Row)
            .collect();
    }
    let mut lines = Vec::new();
    for (section, rows) in report::grouped(findings) {
        lines.push(Line::Heading(section.title()));
        lines.extend(
            expand(&rows, verbose, with_detail)
                .into_iter()
                .map(Line::Row),
        );
    }
    lines
}

fn expand(findings: &[&Finding], verbose: bool, with_detail: bool) -> Vec<Row> {
    let mut rows = Vec::new();
    for f in findings {
        // The deployment runtime row is a list of image assessments, shown
        // inline whenever detail is shown; other rows expand under -v.
        let deploy_row = f.check == "code-deploy-runtime";
        let show_items = verbose || (with_detail && deploy_row);
        let shown = f.display_detail();
        let detail = if verbose && !deploy_row && !f.items.is_empty() {
            shown.split("; ").next().unwrap_or(shown).to_string()
        } else {
            shown.to_string()
        };
        rows.push(Row {
            layer: f.layer.clone(),
            status: Some(f.status),
            nist: nist_cell(f),
            inferred: f.status != Status::Info && f.inferred(),
            detail,
            sub: false,
        });
        if show_items {
            for i in &f.items {
                rows.push(Row {
                    layer: format!("  └ {}", i.name),
                    status: i.status,
                    nist: None,
                    inferred: i.status.is_some_and(|s| s != Status::Info)
                        && report::is_inferred(&i.detail),
                    detail: i.detail.clone(),
                    sub: true,
                });
            }
        }
    }
    rows
}

/// Aligned rows without borders (`--style plain`).
fn plain(lines: &[Line], with_detail: bool, marks: bool, st: &Style) -> String {
    let mut out = String::new();
    let lw = lines
        .iter()
        .filter_map(|l| match l {
            Line::Row(r) => Some(r.layer.chars().count()),
            Line::Heading(_) => None,
        })
        .max()
        .unwrap_or(0);
    let sw = STATUS_WIDTH + usize::from(marks);
    let nist_width = if crate::profile::current() == crate::profile::Profile::Nist {
        40
    } else {
        0
    };
    let nw = lines
        .iter()
        .filter_map(|l| match l {
            Line::Row(r) => r.nist.as_ref().map(|n| n.chars().count()),
            Line::Heading(_) => None,
        })
        .max()
        .unwrap_or(0)
        .max(nist_width);
    let nist_col = if nw > 0 { 2 + nw } else { 0 };
    // "  ● " + layer + "  " + status + "  " (+ nist + "  ")
    let detail_col = 4 + lw + 2 + sw + nist_col + 2;
    let room = st.width.saturating_sub(detail_col);
    let mut have_row = false;
    for (k, line) in lines.iter().enumerate() {
        let f = match line {
            Line::Heading(t) => {
                if k > 0 {
                    out.push('\n');
                }
                out.push_str(&format!("  {}\n", st.bold(t)));
                have_row = false;
                continue;
            }
            Line::Row(r) => r,
        };
        // Breathing room between findings: blank line between top-level rows,
        // not between a finding and its `-v` item lines. `--brief` stays compact.
        if with_detail && !f.sub && have_row {
            out.push('\n');
        }
        have_row = true;
        let layer_pad = " ".repeat(lw - f.layer.chars().count());
        let beside = with_detail && !f.detail.is_empty() && room >= 30;
        let mark = match (f.sub, f.status) {
            (false, Some(s)) => st.dot(s),
            _ => " ".into(),
        };
        let status = match f.status {
            Some(s) => {
                let flag = if marks && f.inferred {
                    st.dim(INFERRED_MARK)
                } else {
                    String::new()
                };
                let used = s.word().chars().count() + usize::from(marks && f.inferred);
                let pad = if beside {
                    " ".repeat(sw - used)
                } else {
                    String::new()
                };
                format!("{}{flag}{pad}", st.status(s))
            }
            None if beside => " ".repeat(sw),
            None => String::new(),
        };
        let layer = if f.sub {
            st.dim(&f.layer)
        } else {
            f.layer.clone()
        };
        out.push_str(&format!("  {mark} {layer}{layer_pad}  {status}"));
        if nw > 0 {
            let cell = f.nist.as_deref().unwrap_or("");
            let pad = " ".repeat(nw - cell.chars().count());
            out.push_str(&format!("  {cell}{pad}"));
        }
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
    out
}

/// Items hidden behind summary rows: show up to five inline; above five,
/// show the first five and point at `-v`.
pub fn verbose_hint(findings: &[Finding], st: &Style) -> Option<String> {
    if st.verbose {
        return None;
    }
    let items: Vec<(&str, &str)> = findings
        .iter()
        .filter(|f| f.check != "code-deploy-runtime")
        .flat_map(|f| {
            f.items
                .iter()
                .map(move |i| (f.layer.as_str(), i.name.as_str()))
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (layer, name) in items.iter().take(5) {
        out.push_str(&format!("  {}\n", st.dim(&format!("{layer}: {name}"))));
    }
    if items.len() > 5 {
        out.push_str(&format!(
            "  {}\n",
            st.dim(&format!(
                "and {} more item{}, add -v",
                items.len() - 5,
                if items.len() - 5 == 1 { "" } else { "s" }
            ))
        ));
    }
    Some(out)
}

/// The header above `pq-doctor heal`: the same logo as the audit, colored on
/// a color terminal and monochrome otherwise.
pub fn heal_header(findings: &[Finding], coverage: &Coverage, st: &Style) -> String {
    let n = findings.len();
    let sub = format!("heal · {n} row{} checked", if n == 1 { "" } else { "s" });
    let mut out = format!("{}\n", st.banner(&sub));
    if let Some(warning) = crate::nist::catalog_warning() {
        out.push_str(&format!("  {}\n\n", st.bold(&warning)));
    }
    // Where the plan starts from.
    let info = findings.iter().filter(|f| f.status == Status::Info).count() as u64;
    let unknown = findings
        .iter()
        .filter(|f| f.status == Status::Unknown)
        .count() as u64;
    if let Some(c) = coverage_with_info(coverage, unknown, info, st) {
        out.push_str(&format!("{} {c}.\n\n", st.bold("Now:")));
    }
    out
}

/// The classical public-key exposure summary, after the rows: a heading,
/// then indented, wrapped lines. `now` is Unix seconds.
pub fn exposure(x: &crate::exposure::Exposure, now: i64, st: &Style) -> String {
    let mut out = String::from("\n");
    let nist = (crate::profile::current() == crate::profile::Profile::Nist)
        .then(crate::nist::catalog_version);
    let content = match nist.as_deref() {
        Some(version) => crate::exposure::lines_for(x, now, Some(version)),
        None => crate::exposure::lines(x, now),
    };
    for (level, line) in content {
        let indent = 2 + 2 * level as usize;
        let lines = wrap(&line, st.width.saturating_sub(indent + 2));
        for (i, l) in lines.iter().enumerate() {
            let pad = " ".repeat(if i == 0 { indent } else { indent + 2 });
            let text = match level {
                0 => st.bold(l),
                1 if i == 0 && l.ends_with(':') => l.clone(),
                1 => st.dim(l),
                _ => l.clone(),
            };
            out.push_str(&format!("{pad}{text}\n"));
        }
    }
    out
}

/// Under `--profile cnsa2`: signatures are listed, not judged.
pub fn cnsa2_signature_note(x: Option<&crate::exposure::Exposure>) -> String {
    let n = x.map_or(0, |x| x.signatures.iter().map(|u| u.count).sum::<u64>());
    let seen = if n == 0 {
        "no classical signature or certificate key was seen".to_string()
    } else {
        format!("{n} classical signature/key uses are listed under Classical public-key exposure")
    };
    format!("CNSA 2.0 also names ML-DSA-87 for signatures; pq-doctor lists signatures for information and doesn't judge them yet: {seen}.")
}

/// Dim, wrapped lines indented by two spaces (footers and hints).
pub fn note(text: &str, st: &Style) -> String {
    wrap(text, st.width.saturating_sub(2))
        .iter()
        .map(|l| format!("  {}\n", st.dim(l)))
        .collect()
}

/// The findings as a table with rounded borders (`--style boxed`). A
/// section is a row of its own with its title in bold.
fn boxed(lines: &[Line], with_detail: bool, marks: bool, st: &Style) -> String {
    use comfy_table::presets::UTF8_FULL_CONDENSED;
    use comfy_table::{Attribute, Cell, Color, ContentArrangement, Table};
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_width(st.width.saturating_sub(2) as u16);
    if st.color {
        t.enforce_styling();
    } else {
        t.force_no_tty();
    }
    let show_nist = crate::profile::current() == crate::profile::Profile::Nist;
    let mut header = vec![
        Cell::new("Layer").add_attribute(Attribute::Bold),
        Cell::new("Status").add_attribute(Attribute::Bold),
    ];
    if show_nist {
        header.push(Cell::new("NIST status (changes)").add_attribute(Attribute::Bold));
    }
    if with_detail {
        header.push(Cell::new("Detail").add_attribute(Attribute::Bold));
    }
    t.set_header(header);
    for line in lines {
        let f = match line {
            Line::Heading(title) => {
                let mut row = vec![
                    // The rule marks it as a heading without color too.
                    Cell::new(format!("── {title}"))
                        .add_attribute(Attribute::Bold)
                        .add_attribute(Attribute::Underlined),
                    Cell::new(""),
                ];
                if show_nist {
                    row.push(Cell::new(""));
                }
                if with_detail {
                    row.push(Cell::new(""));
                }
                t.add_row(row);
                continue;
            }
            Line::Row(r) => r,
        };
        let status = match f.status {
            Some(s) => {
                let color = match s {
                    Status::Pq => Color::Green,
                    Status::Partial => Color::Yellow,
                    Status::NotPq => Color::Red,
                    Status::Unknown => Color::Magenta,
                    Status::Info => Color::Cyan,
                };
                let word = if marks && f.inferred {
                    format!("{}{INFERRED_MARK}", s.word())
                } else {
                    s.word().to_string()
                };
                let c = Cell::new(word).fg(color);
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
        if show_nist {
            row.push(Cell::new(f.nist.as_deref().unwrap_or("")));
        }
        if with_detail {
            row.push(Cell::new(&f.detail));
        }
        t.add_row(row);
    }
    t.to_string().lines().map(|l| format!("  {l}\n")).collect()
}

/// "5 PQ ready · 2 not PQ ready", counting only statuses that occur.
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
    fn status_width_fits_every_label() {
        for s in [
            Status::Pq,
            Status::Partial,
            Status::NotPq,
            Status::Unknown,
            Status::Info,
        ] {
            assert!(s.word().chars().count() <= STATUS_WIDTH, "{}", s.word());
        }
    }

    #[test]
    fn status_column_lines_up() {
        let out = render(&rows(), "host", true, &Style::plain(120));
        // Every status word starts in the same column.
        let starts: Vec<usize> = out
            .lines()
            .filter(|l| ["  + ", "  x ", "  ~ "].iter().any(|m| l.starts_with(m)))
            .filter_map(|l| {
                ["not PQ ready", "partly ready", "PQ ready"]
                    .iter()
                    .filter_map(|w| l.find(w))
                    .min()
            })
            .collect();
        assert_eq!(starts.len(), 3, "{out}");
        assert!(starts.windows(2).all(|w| w[0] == w[1]), "{out}");
    }

    #[test]
    fn findings_are_separated_by_a_blank_line() {
        let out = render(&rows(), "probe", true, &Style::plain(100));
        assert!(out.contains("\n\n  x nginx config"), "{out}");
        assert!(out.contains("\n\n  ~ Tailscale"), "{out}");
        let brief = render(&rows(), "probe", false, &Style::plain(100));
        assert!(!brief.contains("\n\n  x nginx config"), "{brief}");
    }

    #[test]
    fn deploy_runtime_items_are_an_inline_list() {
        use crate::report::Item;
        let f = Finding::new("Deployment runtime TLS", Status::Info, "images assessed")
            .with_check("code-deploy-runtime")
            .with_items(vec![
                Item {
                    name: "Dockerfile:11".into(),
                    status: None,
                    detail: "final runtime stage FROM php:8.3-fpm : official image".into(),
                },
                Item {
                    name: "docker-compose.yml:68".into(),
                    status: Some(Status::NotPq),
                    detail: "compose service 'db' image pgvector/pgvector:pg16".into(),
                },
            ]);
        let out = render(std::slice::from_ref(&f), "code", true, &Style::plain(100));
        assert!(out.contains("└ Dockerfile:11"), "{out}");
        assert!(
            out.contains("final runtime stage FROM php:8.3-fpm"),
            "{out}"
        );
        assert!(out.contains("└ docker-compose.yml:68"), "{out}");
        assert!(!out.contains("Add -v to list"), "{out}");
        let brief = render(&[f], "code", false, &Style::plain(100));
        assert!(!brief.contains("└ Dockerfile:11"), "{brief}");
    }

    #[test]
    fn hidden_items_are_shown_inline_up_to_five() {
        use crate::report::Item;
        let item = |name: &str| Item {
            name: name.into(),
            status: None,
            detail: String::new(),
        };
        let one = vec![Finding::new("Node runtime TLS", Status::Info, "x")
            .with_items(vec![item("src/lib/articles.ts:88")])];
        let hint = verbose_hint(&one, &Style::plain(100)).unwrap();
        assert!(hint.contains("src/lib/articles.ts:88"), "{hint}");
        assert!(!hint.contains("add -v"), "{hint}");
        let six = vec![Finding::new("Node runtime TLS", Status::Info, "x")
            .with_items((1..=6).map(|i| item(&format!("src/f{i}.ts:1"))).collect())];
        let hint = verbose_hint(&six, &Style::plain(100)).unwrap();
        assert!(
            hint.contains("src/f5.ts:1") && !hint.contains("src/f6.ts:1"),
            "{hint}"
        );
        assert!(hint.contains("and 1 more item, add -v"), "{hint}");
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
            out.contains("1 PQ ready · 1 partly ready · 1 not PQ ready"),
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
        assert!(out.contains("\x1b[1;32mPQ\x1b[0m\x1b[32m ready"), "{out}");
        assert!(out.contains("pq-doctor"));
        assert!(out.contains("\x1b[1;31mnot PQ ready"));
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
        let plain = heal_header(&rows(), &Coverage::of(&rows()), &Style::plain(80));
        assert!(plain.trim_start().starts_with(MARK[0]), "{plain}");
        assert!(plain.contains("heal · 3 rows checked"), "{plain}");
        assert!(!plain.contains('\x1b'), "{plain}");
        let st = Style {
            color: true,
            ..Style::plain(80)
        };
        assert!(heal_header(&rows(), &Coverage::of(&rows()), &st)
            .contains(MARK[0].split(' ').next().unwrap().chars().next().unwrap()));
    }

    #[test]
    fn plain_header_shows_the_logo_without_color() {
        let out = header("code · 1 row checked", &Style::plain(100));
        assert!(out.trim_start().starts_with(MARK[0]), "{out}");
        assert!(out.contains("code · 1 row checked"), "{out}");
        assert!(!out.contains('\x1b'), "{out}");
    }

    #[test]
    fn host_table_opens_with_a_verdict_and_groups_rows() {
        let mut fs = rows();
        fs.push(Finding::new(
            "curl outbound",
            Status::NotPq,
            "LibreSSL 3.3.6 has no ML-KEM",
        ));
        fs.push(
            Finding::new("gh (Go CLI)", Status::Pq, "built with go1.27 (inferred)")
                .with_check("go-cli"),
        );
        let out = render(&fs, "host", true, &Style::plain(120));
        assert!(
            out.contains(
                "Verdict: key exchange: 2 of 5 judged rows PQ ready (40%); 3 need action (2 not PQ ready, 1 partly ready)."
            ),
            "{out}"
        );
        // Servers before clients in the "fix first" list.
        assert!(
            out.contains("Fix first: nginx config, curl outbound, Tailscale"),
            "{out}"
        );
        // Sections in order, red first inside each.
        let pos = |s: &str| out.find(s).unwrap_or_else(|| panic!("no {s} in {out}"));
        assert!(pos("This machine") < pos("x nginx config"));
        assert!(pos("x nginx config") < pos("+ System OpenSSL"));
        assert!(pos("+ System OpenSSL") < pos("Outbound"));
        assert!(pos("Outbound") < pos("Developer tools"));
        assert!(pos("Developer tools") < pos("~ Tailscale"));
        assert!(pos("~ Tailscale") < pos("+ gh (Go CLI)"));
        // The inferred row is marked, and the mark explained once.
        assert!(out.contains("PQ ready*"), "{out}");
        assert_eq!(out.matches("* inferred from a version number").count(), 1);
    }

    #[test]
    fn brief_and_other_scopes_stay_flat() {
        let brief = render(&rows(), "host", false, &Style::plain(100));
        assert!(
            !brief.contains("Verdict") && !brief.contains("This machine"),
            "{brief}"
        );
        let probe = render(&rows(), "probe", true, &Style::plain(100));
        assert!(
            probe.contains("Verdict:") && !probe.contains("This machine"),
            "{probe}"
        );
        let logs = render(&rows(), "logs", true, &Style::plain(100));
        assert!(!logs.contains("Verdict"), "{logs}");
    }

    #[test]
    fn verdict_when_nothing_needs_action() {
        let fs = vec![
            Finding::new("System OpenSSL", Status::Pq, "OpenSSL 3.5"),
            Finding::new("Redis (:6379)", Status::Unknown, "timed out"),
        ];
        let v = verdict(&fs, true, &Style::plain(120));
        assert_eq!(
            v,
            "  Verdict: key exchange is PQ ready on 1 of 1 judged row (100%); 1 row could not be tested.\n"
        );
        // Narrow terminals wrap it under the verdict.
        let narrow = verdict(&fs, true, &Style::plain(60));
        assert!(narrow.lines().count() > 1, "{narrow}");
        assert!(narrow.lines().all(|l| l.chars().count() <= 60), "{narrow}");
    }

    #[test]
    fn verdict_mentions_classical_certificates_when_exposure_is_present() {
        use crate::report::Evidence;
        let f = Finding::new(
            "tls a.example:443",
            Status::Pq,
            "key exchange X25519MLKEM768",
        )
        .with_evidence(Evidence {
            protocol: "tls".into(),
            key_exchange: Some("X25519MLKEM768".into()),
            pq_key_exchange: Some("X25519MLKEM768".into()),
            signature: Some("ECDSA_NISTP256_SHA256".into()),
            ..Default::default()
        });
        let v = verdict(&[f], true, &Style::plain(140));
        assert!(
            v.contains("key exchange is PQ ready on 1 of 1 judged row (100%)"),
            "{v}"
        );
        assert!(
            v.contains("Certificates and signatures are classical on 1 of 1"),
            "{v}"
        );
        assert!(!v.contains("nothing classical"), "{v}");
    }

    #[test]
    fn unknown_rows_are_outside_the_judged_denominator() {
        let two_ready_one_unknown = vec![
            Finding::new("a", Status::Pq, "ok"),
            Finding::new("b", Status::Pq, "ok"),
            Finding::new("c", Status::Unknown, "timed out"),
        ];
        let v = verdict(&two_ready_one_unknown, true, &Style::plain(140));
        assert!(v.contains("2 of 2 judged rows (100%)"), "{v}");
        assert!(v.contains("1 row could not be tested"), "{v}");
        let zero_judged = vec![Finding::new("c", Status::Unknown, "timed out")];
        let v = verdict(&zero_judged, true, &Style::plain(140));
        assert!(
            v.contains("nothing judged. 1 row could not be tested."),
            "{v}"
        );
        assert!(!v.contains('%'), "{v}");
        let c = Coverage::of(&two_ready_one_unknown);
        assert_eq!((c.total, c.percent, c.unknown), (2, Some(100), 1));
        let c = Coverage::of(&zero_judged);
        assert_eq!((c.total, c.percent, c.unknown), (0, None, 1));
    }

    #[test]
    fn verdict_with_nothing_to_judge() {
        let fs = vec![Finding::new("SSH keys", Status::Info, "classical")];
        assert_eq!(
            verdict(&fs, true, &Style::plain(100)),
            "  Verdict: nothing judged. 1 info row not judged.\n"
        );
    }

    #[test]
    fn coverage_leaves_out_info_and_counts_partial_as_not_yet() {
        let mut fs = rows();
        fs.push(Finding::new("SSH keys", Status::Info, "classical"));
        let v = verdict(&fs, true, &Style::plain(120));
        assert!(
            v.contains("Verdict: key exchange: 1 of 3 judged rows PQ ready (33%); 1 info row not judged; 2 need action"),
            "{v}"
        );
    }

    #[test]
    fn other_scopes_show_coverage_in_the_tally() {
        for scope in ["pcap", "app"] {
            let out = render(&rows(), scope, true, &Style::plain(120));
            assert!(
                out.contains(
                    "1 PQ ready · 1 partly ready · 1 not PQ ready · 1 of 3 judged rows PQ ready (33%)"
                ),
                "{out}"
            );
        }
        // Verdict scopes give it once, at the top; logs' share row is its coverage.
        let probe = render(&rows(), "probe", true, &Style::plain(120));
        assert_eq!(probe.matches("judged rows PQ ready").count(), 1, "{probe}");
        let logs = render(&rows(), "logs", true, &Style::plain(120));
        assert!(!logs.contains("judged rows PQ ready"), "{logs}");
        // --brief drops the verdict, so the tally carries it.
        let brief = render(&rows(), "host", false, &Style::plain(120));
        assert!(
            brief.contains("1 of 3 judged rows PQ ready (33%)"),
            "{brief}"
        );
    }

    #[test]
    fn heal_header_says_where_the_plan_starts() {
        let h = heal_header(&rows(), &Coverage::of(&rows()), &Style::plain(80));
        assert!(h.contains("Now: 1 of 3 judged rows PQ ready (33%)."), "{h}");
        let none = [Finding::new("x", Status::Info, "")];
        assert!(!heal_header(&none, &Coverage::of(&none), &Style::plain(80)).contains("Now:"));
    }

    #[test]
    fn table_shows_labels_while_json_keeps_its_values() {
        let fs = rows();
        let out = render(&fs, "probe", true, &Style::plain(120));
        for label in ["PQ ready", "not PQ ready", "partly ready"] {
            assert!(out.contains(label), "{label}: {out}");
        }
        assert!(
            !out.contains("not_pq") && !out.contains("post-quantum"),
            "{out}"
        );
        let json = serde_json::to_value(&fs).unwrap();
        let statuses: Vec<&str> = json
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["status"].as_str().unwrap())
            .collect();
        assert_eq!(statuses, ["pq", "not_pq", "partial"]);
        let cov = serde_json::to_value(Coverage::of(&fs)).unwrap();
        assert_eq!(cov["pq"], 1);
        assert_eq!(cov["not_pq"], 1);
        assert_eq!(cov["partial"], 1);
    }

    #[test]
    fn wrap_ignores_colour_codes() {
        let red = "\x1b[1;31mnot\x1b[0m";
        let text = format!("{red} {red} {red}");
        assert_eq!(wrap(&text, 11).len(), 1);
        assert_eq!(visible(red), 3);
    }

    #[test]
    fn boxed_layout_shows_sections_and_marks() {
        let mut fs = rows();
        fs.push(
            Finding::new("gh (Go CLI)", Status::Pq, "built with go1.27 (inferred)")
                .with_check("go-cli"),
        );
        let st = Style {
            layout: Layout::Boxed,
            ..Style::plain(100)
        };
        let out = render(&fs, "host", true, &st);
        assert!(out.contains("│ ── This machine"), "{out}");
        assert!(out.contains("│ ── Developer tools"), "{out}");
        assert!(out.contains("PQ ready*"), "{out}");
        assert!(out.contains("* inferred from a version number"), "{out}");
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
