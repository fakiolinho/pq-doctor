//! Parsing version strings that commands print.

/// Which TLS library a version string names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsLib {
    OpenSsl(u32, u32, u32),
    LibreSsl(u32, u32, u32),
    BoringSsl,
    AwsLc,
    Other(String),
}

impl TlsLib {
    /// Whether this library offers hybrid ML-KEM by default.
    /// `None` when we cannot tell from the version alone.
    pub fn pq_by_default(&self) -> Option<bool> {
        match self {
            // OpenSSL 3.5 made X25519MLKEM768 a default keyshare.
            TlsLib::OpenSsl(maj, min, _) => Some((*maj, *min) >= (3, 5)),
            // LibreSSL: 4.1 imported ML-KEM internally and 4.2 made it a
            // public API, but neither uses it in TLS. 4.3.0 added the
            // X25519MLKEM768 key share, and libssl puts it first in its
            // default client and server groups (libressl-4.3.0-relnotes.txt;
            // OpenBSD src lib/libssl/t1_lib.c, "Hook up X25519MKLEM768 to the
            // TLS 1.3 handshake", 2025-12-04). macOS ships 2.8 and 3.3.
            TlsLib::LibreSsl(maj, min, _) => Some((*maj, *min) >= (4, 3)),
            // BoringSSL builds vary by vendor.
            TlsLib::BoringSsl | TlsLib::Other(_) => None,
            // AWS-LC ships X25519MLKEM768, but whether it is offered is the
            // caller's choice.
            TlsLib::AwsLc => None,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            TlsLib::OpenSsl(a, b, c) => format!("OpenSSL {a}.{b}.{c}"),
            TlsLib::LibreSsl(a, b, c) => format!("LibreSSL {a}.{b}.{c}"),
            TlsLib::BoringSsl => "BoringSSL".into(),
            TlsLib::AwsLc => "AWS-LC".into(),
            TlsLib::Other(s) => s.clone(),
        }
    }
}

/// Parse the first `x.y[.z]` triple found after `prefix` (case-insensitive).
pub fn triple_after(s: &str, prefix: &str) -> Option<(u32, u32, u32)> {
    let lower = s.to_ascii_lowercase();
    let idx = lower.find(&prefix.to_ascii_lowercase())? + prefix.len();
    let rest = &s[idx..];
    let rest = rest.trim_start_matches(|c: char| !c.is_ascii_digit());
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = token.split('.').filter(|p| !p.is_empty());
    let a = parts.next()?.parse().ok()?;
    let b = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let c = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((a, b, c))
}

/// Find the TLS library in output like `openssl version`, `curl -V`,
/// `nginx -V`, PHP's `curl_version()['ssl_version']` or Python's
/// `ssl.OPENSSL_VERSION`.
pub fn tls_lib(s: &str) -> Option<TlsLib> {
    let lower = s.to_ascii_lowercase();
    if lower.contains("boringssl") {
        return Some(TlsLib::BoringSsl);
    }
    if lower.contains("aws-lc") {
        return Some(TlsLib::AwsLc);
    }
    if lower.contains("libressl") {
        let (a, b, c) = triple_after(s, "libressl")?;
        return Some(TlsLib::LibreSsl(a, b, c));
    }
    if lower.contains("openssl") {
        let (a, b, c) = triple_after(s, "openssl")?;
        return Some(TlsLib::OpenSsl(a, b, c));
    }
    for other in [
        "securetransport",
        "schannel",
        "gnutls",
        "wolfssl",
        "mbedtls",
        "rustls",
    ] {
        if lower.contains(other) {
            return Some(TlsLib::Other(other.to_string()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_outputs() {
        assert_eq!(
            tls_lib("OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)"),
            Some(TlsLib::OpenSsl(3, 5, 4))
        );
        assert_eq!(
            tls_lib("curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3"),
            Some(TlsLib::OpenSsl(3, 0, 13))
        );
        assert_eq!(
            tls_lib("curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6"),
            Some(TlsLib::LibreSsl(3, 3, 6))
        );
        assert_eq!(
            tls_lib("built with OpenSSL 3.0.2 15 Mar 2022"),
            Some(TlsLib::OpenSsl(3, 0, 2))
        );
        assert_eq!(tls_lib("OpenSSL 3.6"), Some(TlsLib::OpenSsl(3, 6, 0)));
        assert_eq!(tls_lib("v20.1.0"), None);
    }

    #[test]
    fn pq_threshold() {
        assert_eq!(TlsLib::OpenSsl(3, 5, 0).pq_by_default(), Some(true));
        assert_eq!(TlsLib::OpenSsl(3, 4, 9).pq_by_default(), Some(false));
        assert_eq!(TlsLib::OpenSsl(4, 0, 0).pq_by_default(), Some(true));
        assert_eq!(TlsLib::LibreSsl(3, 3, 6).pq_by_default(), Some(false));
        assert_eq!(TlsLib::LibreSsl(2, 8, 3).pq_by_default(), Some(false));
    }

    #[test]
    fn libressl_verdicts() {
        // Before 4.3: ML-KEM inside libcrypto at most, never in TLS.
        assert_eq!(TlsLib::LibreSsl(3, 9, 2).pq_by_default(), Some(false));
        assert_eq!(TlsLib::LibreSsl(4, 1, 0).pq_by_default(), Some(false));
        assert_eq!(TlsLib::LibreSsl(4, 2, 1).pq_by_default(), Some(false));
        // 4.3.0 offers X25519MLKEM768 by default; OpenBSD 8.0 ships 4.4.
        assert_eq!(TlsLib::LibreSsl(4, 3, 0).pq_by_default(), Some(true));
        assert_eq!(TlsLib::LibreSsl(4, 4, 0).pq_by_default(), Some(true));
        assert_eq!(
            tls_lib("LibreSSL 4.4.0").and_then(|l| l.pq_by_default()),
            Some(true)
        );
        assert_eq!(
            tls_lib("curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 LibreSSL/3.3.6"),
            Some(TlsLib::LibreSsl(3, 3, 6))
        );
    }
}
