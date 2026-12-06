//! A spinner on stderr while a scan runs: what pq-doctor is checking, and
//! for how long. Shown only when stderr is a terminal, and only once the work
//! has taken more than a moment, so quick runs, pipes, CI logs and `--json`
//! output stay exactly as they were.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

static LABEL: Mutex<String> = Mutex::new(String::new());

const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// No spinner for work that finishes sooner than this.
const DELAY: Duration = Duration::from_millis(300);
const TICK: Duration = Duration::from_millis(80);

/// Say what's being checked now. Cheap, and a no-op when no spinner runs.
pub fn step(label: impl Into<String>) {
    if let Ok(mut l) = LABEL.lock() {
        *l = label.into();
    }
}

/// Print a line to stderr without tangling it with the spinner.
pub fn note(msg: &str) {
    let mut err = std::io::stderr().lock();
    if wanted() {
        let _ = write!(err, "\r\x1b[2K");
    }
    let _ = writeln!(err, "{msg}");
}

/// Runs until dropped; dropping it erases the spinner line.
pub struct Spinner {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// Should a spinner be drawn? Only for a person watching a terminal.
pub fn wanted() -> bool {
    std::io::stderr().is_terminal()
        && std::env::var("TERM").map_or(true, |t| t != "dumb")
        && std::env::var_os("CI").is_none()
}

/// Start a spinner with a first label. `color` follows `--color`.
pub fn start(label: &str, color: bool) -> Spinner {
    step(label);
    let stop = Arc::new(AtomicBool::new(false));
    if !wanted() {
        return Spinner { stop, handle: None };
    }
    let flag = stop.clone();
    let handle = std::thread::spawn(move || {
        let started = Instant::now();
        let mut drawn = false;
        let mut i = 0usize;
        while !flag.load(Ordering::Relaxed) {
            std::thread::sleep(TICK);
            if started.elapsed() < DELAY || flag.load(Ordering::Relaxed) {
                continue;
            }
            let label = LABEL.lock().map(|l| l.clone()).unwrap_or_default();
            let secs = started.elapsed().as_secs();
            let frame = FRAMES[i % FRAMES.len()];
            i += 1;
            let line = line(frame, &label, secs, color, width());
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K{line}");
            let _ = err.flush();
            drawn = true;
        }
        if drawn {
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    });
    Spinner {
        stop,
        handle: Some(handle),
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn width() -> usize {
    terminal_size::terminal_size()
        .map(|(w, _)| w.0 as usize)
        .unwrap_or(80)
}

/// "  ⠹ Checking SSH server (:22)…  3s", cut to fit one terminal line.
pub fn line(frame: &str, label: &str, secs: u64, color: bool, width: usize) -> String {
    let elapsed = if secs >= 2 {
        format!("  {secs}s")
    } else {
        String::new()
    };
    // "  " + frame + " " + label + "…" + elapsed must fit, or the line wraps
    // and "\r" can no longer erase it.
    let room = width.saturating_sub(5 + elapsed.chars().count()).max(10);
    let mut label: String = label.chars().take(room).collect();
    if label.chars().count() < room {
        label.push('…');
    }
    if color {
        format!("  \x1b[36m{frame}\x1b[0m {label}\x1b[2m{elapsed}\x1b[0m")
    } else {
        format!("  {frame} {label}{elapsed}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_fits_and_shows_time() {
        assert_eq!(line("⠋", "Checking SSH", 0, false, 80), "  ⠋ Checking SSH…");
        assert_eq!(
            line("⠋", "Checking SSH", 5, false, 80),
            "  ⠋ Checking SSH…  5s"
        );
        let long = "x".repeat(200);
        assert!(line("⠋", &long, 12, false, 60).chars().count() <= 60);
        assert!(line("⠋", "SSH", 3, true, 80).contains("\x1b[36m⠋"));
    }

    #[test]
    fn no_spinner_without_a_terminal() {
        // Tests run with stderr captured, so nothing is drawn and drop is instant.
        let s = start("Checking", false);
        step("Still checking");
        drop(s);
    }
}
