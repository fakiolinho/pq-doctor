#![cfg_attr(not(windows), allow(dead_code))]
//! Windows checks. Schannel (Windows' own TLS, used by IIS, RDP, .NET,
//! PowerShell and curl.exe) supports hybrid ML-KEM groups from Windows 11
//! 24H2/25H2 build 26100.8514 (KB5089573) and Windows Server 2025 (KB5099536),
//! but leaves them disabled: they must be enabled with Enable-TlsEccCurve or
//! the "ECC Curve Order" group policy.
//!
//! The parsing here is platform-independent so it can be tested anywhere;
//! `audit()` only runs commands on Windows.

use crate::report::{Finding, Status};

/// Group names from `Get-TlsEccCurve` output, in priority order.
pub fn parse_curves(out: &str) -> Vec<String> {
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('-'))
        .map(str::to_string)
        .collect()
}

/// The `EccCurves` list from `reg query ... /v EccCurves` output
/// ("EccCurves    REG_MULTI_SZ    NistP384\0NistP256"), if set.
pub fn parse_reg_curves(out: &str) -> Option<Vec<String>> {
    let line = out
        .lines()
        .find(|l| l.contains("EccCurves") && l.contains("REG_MULTI_SZ"))?;
    let data = line.split("REG_MULTI_SZ").nth(1)?.trim();
    let v: Vec<String> = data
        .split("\\0")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    (!v.is_empty()).then_some(v)
}

/// Group Policy key that overrides the local curve list (and Enable-TlsEccCurve).
pub const POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002";

/// (build, revision) from `cmd /c ver`: "Microsoft Windows [Version 10.0.26100.8524]".
pub fn parse_build(ver: &str) -> Option<(u32, u32)> {
    let inside = ver.split("Version").nth(1)?;
    let nums: Vec<u32> = inside
        .trim()
        .trim_end_matches(']')
        .split('.')
        .filter_map(|p| p.trim().parse().ok())
        .collect();
    Some((*nums.get(2)?, *nums.get(3).unwrap_or(&0)))
}

/// Does this build's Schannel support the ML-KEM hybrids?
pub fn build_supports_mlkem(build: (u32, u32)) -> bool {
    match build.0 {
        // Windows 11 24H2 / 25H2 and Windows Server 2025 share the 26100 base.
        26100 | 26200 => build.1 >= 8514,
        b if b >= 28000 => true,
        _ => false,
    }
}

fn is_mlkem(name: &str) -> bool {
    name.to_ascii_lowercase().contains("mlkem")
}

pub fn schannel_finding(
    curves: Option<&[String]>,
    build: Option<(u32, u32)>,
    policy: Option<&[String]>,
) -> Finding {
    let by_policy = if policy.is_some() {
        " The curve list is set by Group Policy, which overrides Enable-TlsEccCurve."
    } else {
        ""
    };
    let build_s = build
        .map(|(b, r)| format!("build {b}.{r}"))
        .unwrap_or_else(|| "unknown build".into());
    let f = match curves {
        Some(c) if c.first().is_some_and(|g| is_mlkem(g)) => Finding::new(
            "Windows Schannel",
            Status::Pq,
            format!("{build_s}: {} is enabled and first (preview feature)", c[0]),
        ),
        Some(c) if c.iter().any(|g| is_mlkem(g)) => Finding::new(
            "Windows Schannel",
            Status::Partial,
            format!(
                "{build_s}: an ML-KEM group is enabled but not first ({}), so clients may still get {}.{by_policy}",
                c.join(", "),
                c.first().map(String::as_str).unwrap_or("?")
            ),
        ),
        Some(_) if build.is_some_and(build_supports_mlkem) => Finding::new(
            "Windows Schannel",
            Status::NotPq,
            format!("{build_s}: supports X25519_MLKEM768, but it's disabled (Windows' default).{by_policy}"),
        ),
        _ => Finding::new(
            "Windows Schannel",
            Status::NotPq,
            format!("{build_s}: this Windows has no ML-KEM in Schannel yet; it needs an update"),
        ),
    };
    f.with_check("schannel")
}

#[cfg(windows)]
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(cmd).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&o.stdout).to_string())
}

/// Every Windows check. Empty on other systems.
#[cfg(windows)]
pub fn audit(offline: bool) -> Vec<Finding> {
    let mut f = Vec::new();
    let build = run("cmd", &["/c", "ver"]).and_then(|v| parse_build(&v));
    let curves = run(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "Get-TlsEccCurve | ForEach-Object { $_ }",
        ],
    )
    .map(|o| parse_curves(&o))
    .filter(|c| !c.is_empty());
    let policy =
        run("reg", &["query", POLICY_KEY, "/v", "EccCurves"]).and_then(|o| parse_reg_curves(&o));
    let schannel = schannel_finding(curves.as_deref(), build, policy.as_deref());
    let schannel_status = schannel.status;
    let schannel_detail = schannel.detail.clone();
    f.push(schannel);

    if std::path::Path::new(r"C:\Windows\System32\inetsrv\w3wp.exe").exists() {
        f.push(
            Finding::new(
                "IIS",
                schannel_status,
                format!("IIS uses Schannel: {schannel_detail}"),
            )
            .with_check("schannel"),
        );
    }

    // PowerShell / .NET outbound goes through Schannel: test it for real.
    if !offline {
        let script = format!(
            "try {{ (Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 '{}').Content }} catch {{ 'error=' + $_ }}",
            crate::host::TRACE_URL
        );
        if let Some(out) = run("powershell", &["-NoProfile", "-Command", &script]) {
            if out.contains("kex=") {
                f.push(
                    crate::host::outbound_finding(
                        "PowerShell outbound (Schannel)",
                        Some("Schannel"),
                        Some(&out),
                    )
                    .with_check("schannel"),
                );
            }
        }
    }
    f
}

#[cfg(not(windows))]
pub fn audit(_offline: bool) -> Vec<Finding> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds() {
        assert_eq!(
            parse_build("\r\nMicrosoft Windows [Version 10.0.26100.8524]\r\n"),
            Some((26100, 8524))
        );
        assert!(build_supports_mlkem((26100, 8524)));
        assert!(build_supports_mlkem((26100, 33158)));
        assert!(!build_supports_mlkem((26100, 4000)));
        assert!(!build_supports_mlkem((22631, 9999)));
        assert!(build_supports_mlkem((28000, 2340)));
    }

    #[test]
    fn verdicts() {
        let default = parse_curves("curve25519\r\nNistP256\r\nNistP384\r\n");
        let f = schannel_finding(Some(&default), Some((26100, 8524)), None);
        assert_eq!(f.status, Status::NotPq);
        assert!(f.detail.contains("disabled") && !f.detail.contains("Group Policy"));
        let old = schannel_finding(Some(&default), Some((22631, 4460)), None);
        assert!(old.detail.contains("needs an update"));
        // Real output from a Windows Server 2025 runner, before and after.
        let pinned = parse_curves("NistP384\r\nNistP256\r\n");
        let policy = parse_reg_curves("\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002\r\n    EccCurves    REG_MULTI_SZ    NistP384\\0NistP256\r\n").unwrap();
        assert_eq!(policy, ["NistP384", "NistP256"]);
        let f = schannel_finding(Some(&pinned), Some((26100, 33828)), Some(&policy));
        assert_eq!(f.status, Status::NotPq);
        assert!(f.detail.contains("Group Policy"));
        let on = parse_curves("x25519_mlkem768\r\ncurve25519\r\nNistP256\r\nNistP384\r\n");
        assert_eq!(
            schannel_finding(Some(&on), Some((26100, 33828)), Some(&policy)).status,
            Status::Pq
        );
        let second = parse_curves("curve25519\r\nX25519_MLKEM768\r\n");
        assert_eq!(
            schannel_finding(Some(&second), Some((26100, 8524)), None).status,
            Status::Partial
        );
        assert_eq!(
            parse_reg_curves("ERROR: The system was unable to find the specified registry key"),
            None
        );
    }
}
