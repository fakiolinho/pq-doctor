//! pq-doctor's library target: the TLS ClientHello parser, shared with
//! pq-lab. Nothing else is exposed here; the CLI stays in the binary.

pub mod nist;

pub mod parser {
    // TLS ClientHello parsing shared by `pq-doctor pcap` and `pq-lab`.
    //
    // The parser reads the handshake message body (the bytes after the 4-byte
    // handshake header), never panics on malformed input, and keeps every length
    // inside the slice it was given. It does not depend on any other module so
    // the library target can expose it on its own.

    /// TLS named group (key exchange) name by codepoint, as pq-doctor prints it.
    pub fn group_name(code: u16) -> String {
        match code {
            c if is_grease(c) => "GREASE".into(),
            _ => group_name_opt(code)
                .map(String::from)
                .unwrap_or_else(|| format!("0x{code:04x}")),
        }
    }

    /// Name of a named group, or `None` when the codepoint is not in the table.
    pub fn group_name_opt(code: u16) -> Option<&'static str> {
        const RFC8422: [&str; 25] = [
            "sect163k1",
            "sect163r1",
            "sect163r2",
            "sect193r1",
            "sect193r2",
            "sect233k1",
            "sect233r1",
            "sect239k1",
            "sect283k1",
            "sect283r1",
            "sect409k1",
            "sect409r1",
            "sect571k1",
            "sect571r1",
            "secp160k1",
            "secp160r1",
            "secp160r2",
            "secp192k1",
            "secp192r1",
            "secp224k1",
            "secp224r1",
            "secp256k1",
            "secp256r1",
            "secp384r1",
            "secp521r1",
        ];
        Some(match code {
            1..=25 => RFC8422[code as usize - 1],
            0x001a => "brainpoolP256r1",
            0x001b => "brainpoolP384r1",
            0x001c => "brainpoolP512r1",
            0x001d => "X25519",
            0x001e => "X448",
            0x001f => "brainpoolP256r1tls13",
            0x0020 => "brainpoolP384r1tls13",
            0x0021 => "brainpoolP512r1tls13",
            0x0022 => "GC256A",
            0x0023 => "GC256B",
            0x0024 => "GC256C",
            0x0025 => "GC256D",
            0x0026 => "GC512A",
            0x0027 => "GC512B",
            0x0028 => "GC512C",
            0x0029 => "curveSM2",
            0x0100 => "FFDHE2048",
            0x0101 => "FFDHE3072",
            0x0102 => "FFDHE4096",
            0x0103 => "FFDHE6144",
            0x0104 => "FFDHE8192",
            0x0200 => "MLKEM512",
            0x0201 => "MLKEM768",
            0x0202 => "MLKEM1024",
            0x11eb => "SecP256r1MLKEM768",
            0x11ec => "X25519MLKEM768",
            0x11ed => "SecP384r1MLKEM1024",
            0x11ee => "curveSM2MLKEM768",
            0x6399 => "X25519Kyber768Draft00",
            0x639a => "SecP256r1Kyber768Draft00",
            0xff01 => "arbitrary_explicit_prime_curves",
            0xff02 => "arbitrary_explicit_char2_curves",
            _ => return None,
        })
    }

    /// Name of a TLS signature scheme (SignatureScheme codepoint).
    pub fn signature_scheme_name(code: u16) -> String {
        let name = match code {
            0x0201 => "rsa_pkcs1_sha1",
            0x0203 => "ecdsa_sha1",
            0x0401 => "rsa_pkcs1_sha256",
            0x0403 => "ecdsa_secp256r1_sha256",
            0x0501 => "rsa_pkcs1_sha384",
            0x0503 => "ecdsa_secp384r1_sha384",
            0x0601 => "rsa_pkcs1_sha512",
            0x0603 => "ecdsa_secp521r1_sha512",
            0x0804 => "rsa_pss_rsae_sha256",
            0x0805 => "rsa_pss_rsae_sha384",
            0x0806 => "rsa_pss_rsae_sha512",
            0x0807 => "ed25519",
            0x0808 => "ed448",
            0x0809 => "rsa_pss_pss_sha256",
            0x080a => "rsa_pss_pss_sha384",
            0x080b => "rsa_pss_pss_sha512",
            0x0904 => "ML-DSA-44",
            0x0905 => "ML-DSA-65",
            0x0906 => "ML-DSA-87",
            0x0704 => "ecdsa_brainpoolP256r1tls13_sha256",
            0x0705 => "ecdsa_brainpoolP384r1tls13_sha384",
            0x0706 => "ecdsa_brainpoolP512r1tls13_sha512",
            0x081a => "ecdsa_sha224",
            0x081b => "ecdsa_sha256",
            0x081c => "ecdsa_sha384",
            0x081d => "ecdsa_sha512",
            c if is_grease(c) => return "GREASE".into(),
            _ => return format!("0x{code:04x}"),
        };
        name.into()
    }

    /// Name of a TLS cipher suite codepoint.
    pub fn cipher_suite_name(code: u16) -> String {
        let name = match code {
            0x1301 => "TLS_AES_128_GCM_SHA256",
            0x1302 => "TLS_AES_256_GCM_SHA384",
            0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
            0x1304 => "TLS_AES_128_CCM_SHA256",
            0x1305 => "TLS_AES_128_CCM_8_SHA256",
            0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
            0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
            0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
            0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
            0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
            0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
            0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            0xccaa => "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            0xccad => "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            0x009e => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            0x009f => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            0xc09f => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
            0xc0a3 => "TLS_DHE_RSA_WITH_AES_128_CCM",
            0xc0a7 => "TLS_DHE_RSA_WITH_AES_128_CCM_8",
            0xc0ac => "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
            0xc0ad => "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
            0xc0ae => "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
            0xc0af => "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
            c if is_grease(c) => return "GREASE".into(),
            _ => return format!("0x{code:04x}"),
        };
        name.into()
    }

    /// Name of a TLS protocol version codepoint.
    pub fn protocol_version_name(code: u16) -> String {
        let name = match code {
            0x0300 => "SSL 3.0",
            0x0301 => "TLS 1.0",
            0x0302 => "TLS 1.1",
            0x0303 => "TLS 1.2",
            0x0304 => "TLS 1.3",
            c if is_grease(c) => return "GREASE".into(),
            _ => return format!("0x{code:04x}"),
        };
        name.into()
    }

    /// A codepoint rendered as "Name (0xhex)", the form pq-lab's JSON uses.
    pub fn codepoint_label(code: u16, name: &str) -> String {
        format!("{name} (0x{code:04x})")
    }

    /// GREASE (RFC 8701): values clients add so servers keep ignoring unknown
    /// codepoints. Never a real group, cipher or version.
    pub fn is_grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
    }

    /// Whether a group name is post-quantum or hybrid (ML-KEM/Kyber).
    pub fn is_pq_group_name(name: &str) -> bool {
        let n = name.to_ascii_uppercase();
        n.contains("MLKEM") || n.contains("KYBER") || n.contains("ML_KEM")
    }

    #[derive(Debug, Default, Clone)]
    pub struct ClientHello {
        /// legacy_version field of the ClientHello body.
        pub version: u16,
        pub sni: Option<String>,
        /// supported_groups (extension 10), GREASE left out.
        pub groups: Vec<u16>,
        /// key_share groups (extension 51), GREASE left out.
        pub shares: Vec<u16>,
        /// All supported_groups codepoints including GREASE.
        pub raw_groups: Vec<u16>,
        /// Cipher suites including GREASE.
        pub ciphers: Vec<u16>,
        /// Extension types in order.
        pub exts: Vec<u16>,
        /// signature_algorithms (extension 13).
        pub sig_algs: Vec<u16>,
        /// signature_algorithms_cert (extension 50), if present.
        pub sig_algs_cert: Option<Vec<u16>>,
        /// supported_versions (extension 43).
        pub versions: Vec<u16>,
        /// ALPN protocols (extension 16) in the order offered.
        pub alpn: Vec<Vec<u8>>,
        /// Session ID bytes (extension-independent, kept for HRR/echo checks).
        pub session_id: Vec<u8>,
    }

    impl ClientHello {
        /// supported_groups as labels "Name (0xhex)".
        pub fn supported_groups(&self) -> Vec<String> {
            self.groups
                .iter()
                .map(|g| codepoint_label(*g, &group_name(*g)))
                .collect()
        }
        pub fn key_share_groups(&self) -> Vec<String> {
            self.shares
                .iter()
                .map(|g| codepoint_label(*g, &group_name(*g)))
                .collect()
        }
        pub fn signature_algorithms(&self) -> Vec<String> {
            self.sig_algs
                .iter()
                .map(|s| codepoint_label(*s, &signature_scheme_name(*s)))
                .collect()
        }
        pub fn signature_algorithms_cert(&self) -> Option<Vec<String>> {
            self.sig_algs_cert.as_ref().map(|list| {
                list.iter()
                    .map(|s| codepoint_label(*s, &signature_scheme_name(*s)))
                    .collect()
            })
        }
        pub fn supported_versions(&self) -> Vec<String> {
            self.versions
                .iter()
                .map(|v| codepoint_label(*v, &protocol_version_name(*v)))
                .collect()
        }
        pub fn cipher_suites(&self) -> Vec<String> {
            self.ciphers
                .iter()
                .map(|c| codepoint_label(*c, &cipher_suite_name(*c)))
                .collect()
        }
        pub fn alpn_protocols(&self) -> Vec<String> {
            self.alpn
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect()
        }
    }

    struct Rd<'a>(&'a [u8]);

    impl<'a> Rd<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            if self.0.len() < n {
                return None;
            }
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Some(a)
        }
        fn u8(&mut self) -> Option<u8> {
            self.take(1).map(|b| b[0])
        }
        fn u16(&mut self) -> Option<u16> {
            self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
        }
        fn vec8(&mut self) -> Option<&'a [u8]> {
            let n = self.u8()? as usize;
            self.take(n)
        }
        fn vec16(&mut self) -> Option<&'a [u8]> {
            let n = self.u16()? as usize;
            self.take(n)
        }
        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }

    fn u16s(b: &[u8]) -> Vec<u16> {
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|w| u16::from_be_bytes(*w))
            .collect()
    }

    /// Parse a ClientHello handshake body (the bytes after the 4-byte handshake
    /// header: type 1, 24-bit length).
    pub fn parse_client_hello(b: &[u8]) -> Option<ClientHello> {
        let mut r = Rd(b);
        let mut ch = ClientHello {
            version: r.u16()?,
            ..Default::default()
        };
        r.take(32)?;
        ch.session_id = r.vec8()?.to_vec();
        ch.ciphers = u16s(r.vec16()?);
        r.vec8()?;
        if r.is_empty() {
            return Some(ch);
        }
        let mut ext = Rd(r.vec16()?);
        while !ext.is_empty() {
            let typ = ext.u16()?;
            ch.exts.push(typ);
            let mut body = Rd(ext.vec16()?);
            match typ {
                0 => {
                    let mut list = Rd(body.vec16()?);
                    while !list.is_empty() {
                        let kind = list.u8()?;
                        let name = list.vec16()?;
                        if kind == 0
                            && !name.is_empty()
                            && name.len() <= 255
                            && name.iter().all(|c| c.is_ascii_graphic())
                        {
                            ch.sni = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
                        }
                    }
                }
                10 => {
                    let mut list = Rd(body.vec16()?);
                    while let Some(g) = list.u16() {
                        ch.raw_groups.push(g);
                        if !is_grease(g) {
                            ch.groups.push(g);
                        }
                    }
                }
                13 => ch.sig_algs = u16s(body.vec16()?),
                50 => {
                    // signature_algorithms_cert: same shape as extension 13.
                    if let Some(list) = body.vec16() {
                        ch.sig_algs_cert = Some(u16s(list));
                    }
                }
                16 => {
                    if let Some(list) = body.vec16() {
                        let mut list = Rd(list);
                        while !list.is_empty() {
                            let proto = list.vec8()?;
                            ch.alpn.push(proto.to_vec());
                        }
                    }
                }
                43 => ch.versions = u16s(body.vec8()?),
                51 => {
                    let mut list = Rd(body.vec16()?);
                    while !list.is_empty() {
                        let g = list.u16()?;
                        list.vec16()?;
                        if !is_grease(g) {
                            ch.shares.push(g);
                        }
                    }
                }
                _ => {}
            }
        }
        Some(ch)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn hello_with(groups: &[u16], shares: &[u16], sigs: &[u16]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]);
            body.extend_from_slice(&[0u8; 32]);
            body.push(0); // session id
            body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
            body.push(1);
            body.push(0);
            let mut exts = Vec::new();
            if !groups.is_empty() {
                let mut b = Vec::new();
                b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
                for g in groups {
                    b.extend_from_slice(&g.to_be_bytes());
                }
                exts.extend_from_slice(&[0x00, 0x0a]);
                exts.extend_from_slice(&(b.len() as u16).to_be_bytes());
                exts.extend_from_slice(&b);
            }
            if !sigs.is_empty() {
                let mut b = Vec::new();
                b.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
                for s in sigs {
                    b.extend_from_slice(&s.to_be_bytes());
                }
                exts.extend_from_slice(&[0x00, 0x0d]);
                exts.extend_from_slice(&(b.len() as u16).to_be_bytes());
                exts.extend_from_slice(&b);
            }
            if !shares.is_empty() {
                let mut entries = Vec::new();
                for g in shares {
                    entries.extend_from_slice(&g.to_be_bytes());
                    entries.extend_from_slice(&[0x00, 0x01, 0x00]);
                }
                let mut b = Vec::new();
                b.extend_from_slice(&(entries.len() as u16).to_be_bytes());
                b.extend_from_slice(&entries);
                exts.extend_from_slice(&[0x00, 0x33]);
                exts.extend_from_slice(&(b.len() as u16).to_be_bytes());
                exts.extend_from_slice(&b);
            }
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            body
        }

        #[test]
        fn parses_groups_shares_and_sigalgs() {
            let body = hello_with(
                &[0x11ec, 0x001d, 0x0a0a],
                &[0x001d],
                &[0x0905, 0x0403, 0x0807],
            );
            let ch = parse_client_hello(&body).unwrap();
            assert_eq!(ch.groups, vec![0x11ec, 0x001d]);
            assert_eq!(ch.shares, vec![0x001d]);
            assert_eq!(ch.sig_algs, vec![0x0905, 0x0403, 0x0807]);
            assert_eq!(ch.supported_groups()[0], "X25519MLKEM768 (0x11ec)");
            assert_eq!(ch.signature_algorithms()[0], "ML-DSA-65 (0x0905)");
        }

        #[test]
        fn rejects_truncated_input() {
            assert!(parse_client_hello(&[]).is_none());
            assert!(parse_client_hello(&[3, 3, 0]).is_none());
            let body = hello_with(&[0x001d], &[0x001d], &[]);
            assert!(parse_client_hello(&body[..body.len() - 3]).is_none());
        }

        #[test]
        fn names_and_grease() {
            assert_eq!(group_name(0x11ec), "X25519MLKEM768");
            assert_eq!(group_name(0x11ed), "SecP384r1MLKEM1024");
            assert_eq!(group_name(0x001d), "X25519");
            assert_eq!(group_name(0x1234), "0x1234");
            assert_eq!(group_name(0x0a0a), "GREASE");
            assert!(is_grease(0x0a0a) && is_grease(0xfafa) && !is_grease(0x0a1a));
            assert_eq!(cipher_suite_name(0x1302), "TLS_AES_256_GCM_SHA384");
            assert_eq!(signature_scheme_name(0x0906), "ML-DSA-87");
            assert_eq!(protocol_version_name(0x0304), "TLS 1.3");
        }
    }
}
