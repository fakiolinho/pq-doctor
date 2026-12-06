//! Privileges: pq-doctor needs none. Without root it does what it can, and
//! the checks that hit a permission wall record it here, so the scan can end
//! with one line saying what root (or which Linux capability) would add.

use std::sync::Mutex;

/// What a privileged run would add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Need {
    /// Config files and config dumps only root can read (`nginx -T`, Apache,
    /// telephony configs).
    Config,
    /// Which process owns a listening port, and that process's binary and
    /// libraries (`/proc/<pid>/fd`, `exe`, `maps`; `lsof` on macOS).
    Processes,
}

impl Need {
    /// The Linux capability that grants it without full root.
    pub fn capability(self) -> &'static str {
        match self {
            Need::Config => "CAP_DAC_READ_SEARCH",
            Need::Processes => "CAP_SYS_PTRACE",
        }
    }

    /// Bit number in `/proc/self/status` `CapEff`.
    fn bit(self) -> u32 {
        match self {
            Need::Config => 2,     // CAP_DAC_READ_SEARCH
            Need::Processes => 19, // CAP_SYS_PTRACE
        }
    }

    /// What the capability is for, in a few words.
    pub fn purpose(self) -> &'static str {
        match self {
            Need::Config => "config files",
            Need::Processes => "process-to-port mapping",
        }
    }
}

/// The docs page on network use and privileges.
pub const SECURITY_PAGE: &str = "https://fakiolinho.github.io/pq-doctor/reference/security/";

static LIMITED: Mutex<Vec<(Need, String)>> = Mutex::new(Vec::new());

/// Record that something couldn't be read for lack of privilege.
pub fn limited(need: Need, what: impl Into<String>) {
    let what = what.into();
    if let Ok(mut v) = LIMITED.lock() {
        if !v.iter().any(|(n, w)| *n == need && *w == what) {
            v.push((need, what));
        }
    }
}

/// Everything recorded so far, in the order it was found.
pub fn take() -> Vec<(Need, String)> {
    LIMITED
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default()
}

/// Effective user is root (Administrator is not detected on Windows).
pub fn is_root() -> bool {
    if cfg!(target_os = "linux") {
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            return status_euid(&s) == Some(0);
        }
    }
    if cfg!(unix) {
        return std::process::Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
    }
    false
}

/// The effective UID from a `/proc/<pid>/status`.
pub fn status_euid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `CapEff` from a `/proc/<pid>/status`.
pub fn status_capeff(status: &str) -> Option<u64> {
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

/// Does this process hold the capability for `need` (Linux only)?
fn has_capability(need: Need) -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| status_capeff(&s))
            .is_some_and(|c| c & (1 << need.bit()) != 0)
}

/// The one closing line for a scan that hit permission walls, or `None`.
/// `privileged` is the `--privileged` flag; `root` and `has_cap` describe
/// this process.
pub fn closing_line(
    limited: &[(Need, String)],
    privileged: bool,
    root: bool,
    has_cap: &dyn Fn(Need) -> bool,
    linux: bool,
) -> Option<String> {
    if limited.is_empty() {
        return None;
    }
    let what = limited
        .iter()
        .map(|(_, w)| w.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut needs: Vec<Need> = limited.iter().map(|(n, _)| *n).collect();
    needs.sort();
    needs.dedup();
    // Root is the opt-in, and there's nothing more to opt in to.
    if root {
        return None;
    }
    let missing: Vec<Need> = needs.iter().copied().filter(|n| !has_cap(*n)).collect();
    let caps = |ns: &[Need]| {
        ns.iter()
            .map(|n| format!("{} ({})", n.capability(), n.purpose()))
            .collect::<Vec<_>>()
            .join(" and ")
    };
    if privileged {
        return Some(if linux && !missing.is_empty() {
            format!(
                "--privileged is set, but this process is not root and lacks {}: {what} stayed unreadable.",
                caps(&missing)
            )
        } else {
            format!("--privileged is set, but these stayed unreadable: {what}.")
        });
    }
    let how = if linux {
        format!("as root, or with only {}", caps(&needs))
    } else {
        "as root".to_string()
    };
    Some(format!(
        "Not readable as this user: {what}. To include them, opt in: `pq-doctor scan --privileged`, run {how}. See {SECURITY_PAGE}"
    ))
}

/// The closing line for this process.
pub fn closing_line_here(privileged: bool) -> Option<String> {
    closing_line(
        &take(),
        privileged,
        is_root(),
        &has_capability,
        cfg!(target_os = "linux"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str =
        "Name:\tpq-doctor\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000080004\n";

    #[test]
    fn reads_status() {
        assert_eq!(status_euid(STATUS), Some(1000));
        assert_eq!(status_euid("Uid:\t1000\t0\t0\t0\n"), Some(0));
        let c = status_capeff(STATUS).unwrap();
        assert!(c & (1 << Need::Config.bit()) != 0);
        assert!(c & (1 << Need::Processes.bit()) != 0);
        assert_eq!(status_capeff("CapEff:\t0000000000000000\n"), Some(0));
    }

    #[test]
    fn closing_lines() {
        let none = |_: Need| false;
        assert_eq!(closing_line(&[], false, false, &none, true), None);
        let l = vec![
            (Need::Config, "nginx config (nginx -T)".to_string()),
            (Need::Processes, "owners of 2 listening ports".to_string()),
        ];
        let line = closing_line(&l, false, false, &none, true).unwrap();
        assert!(line.contains("nginx config (nginx -T), owners of 2 listening ports"));
        assert!(line.contains("CAP_DAC_READ_SEARCH (config files) and CAP_SYS_PTRACE"));
        assert!(line.contains("pq-doctor scan --privileged"));
        assert!(!line.contains("sudo"));
        assert_eq!(line.lines().count(), 1);
        let mac = closing_line(&l, false, false, &none, false).unwrap();
        assert!(mac.contains("run as root.") && !mac.contains("CAP_"));
        let p = closing_line(&l, true, false, &|n| n == Need::Config, true).unwrap();
        assert!(p.starts_with("--privileged is set") && p.contains("lacks CAP_SYS_PTRACE"));
        assert!(!p.contains("CAP_DAC"));
        assert_eq!(closing_line(&l, false, true, &none, true), None);
    }
}
