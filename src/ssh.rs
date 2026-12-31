//! SSH probe: read the server's KEXINIT, which is sent in the clear right
//! after the version banners, and list its key-exchange and host-key
//! algorithms. No authentication is attempted.

use std::io::{Read, Write};
use std::time::Duration;

use anyhow::{bail, Context, Result};

const SSH_MSG_KEXINIT: u8 = 20;

/// Post-quantum (hybrid) SSH key exchanges, per OpenSSH and RFC 10042.
pub const PQ_KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

#[derive(Debug, Clone)]
pub struct SshProbe {
    /// host:port contacted.
    pub endpoint: String,
    pub banner: String,
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
}

impl SshProbe {
    pub fn pq_kex(&self) -> Vec<&str> {
        self.kex
            .iter()
            .filter(|k| PQ_KEX.contains(&k.as_str()))
            .map(String::as_str)
            .collect()
    }
}

pub fn probe(host: &str, port: u16, timeout: Duration) -> Result<SshProbe> {
    let mut sock = crate::tls::connect(host, port, timeout)?;
    sock.write_all(format!("SSH-2.0-pq-doctor_{}\r\n", env!("CARGO_PKG_VERSION")).as_bytes())?;

    // Servers may send other lines before the identification string.
    let mut banner = String::new();
    for _ in 0..32 {
        let line = read_line(&mut sock)?;
        if line.starts_with("SSH-") {
            banner = line;
            break;
        }
    }
    if banner.is_empty() {
        bail!("no SSH identification string");
    }

    let mut len = [0u8; 4];
    sock.read_exact(&mut len)
        .context("reading KEXINIT length")?;
    let len = u32::from_be_bytes(len) as usize;
    if !(6..=256 * 1024).contains(&len) {
        bail!("implausible SSH packet length {len}");
    }
    let mut packet = vec![0u8; len];
    sock.read_exact(&mut packet).context("reading KEXINIT")?;
    let (kex, host_keys) = parse_kexinit_packet(&packet)?;
    Ok(SshProbe {
        endpoint: format!("{host}:{port}"),
        banner,
        kex,
        host_keys,
    })
}

fn read_line(sock: &mut std::net::TcpStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if crate::tls::NoIntr(&mut *sock).read(&mut b)? == 0 {
            bail!("connection closed during banner");
        }
        if b[0] == b'\n' {
            break;
        }
        buf.push(b[0]);
        if buf.len() > 255 {
            bail!("banner line too long");
        }
    }
    Ok(String::from_utf8_lossy(&buf)
        .trim_end_matches('\r')
        .to_string())
}

/// `packet` is everything after the 4-byte length: padding_length, payload,
/// padding. Returns (kex_algorithms, server_host_key_algorithms).
pub fn parse_kexinit_packet(packet: &[u8]) -> Result<(Vec<String>, Vec<String>)> {
    let pad = *packet.first().context("empty packet")? as usize;
    let end = packet
        .len()
        .checked_sub(pad)
        .filter(|e| *e > 1)
        .context("padding longer than packet")?;
    let payload = &packet[1..end];
    if payload.first() != Some(&SSH_MSG_KEXINIT) {
        bail!("first packet is not KEXINIT");
    }
    // message byte + 16-byte cookie
    let mut rest = payload.get(17..).context("KEXINIT too short")?;
    let kex = name_list(&mut rest)?;
    let host_keys = name_list(&mut rest)?;
    Ok((kex, host_keys))
}

fn name_list(buf: &mut &[u8]) -> Result<Vec<String>> {
    if buf.len() < 4 {
        bail!("truncated name-list");
    }
    let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let end = n.checked_add(4).context("name-list too long")?;
    let body = buf.get(4..end).context("truncated name-list body")?;
    *buf = &buf[end..];
    let s = std::str::from_utf8(body).context("name-list is not UTF-8")?;
    Ok(s.split(',')
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(kex: &str, hk: &str, pad: usize) -> Vec<u8> {
        let mut p = vec![pad as u8, SSH_MSG_KEXINIT];
        p.extend([7u8; 16]);
        for s in [kex, hk, "aes128-ctr", "aes128-ctr"] {
            p.extend((s.len() as u32).to_be_bytes());
            p.extend(s.as_bytes());
        }
        p.extend(vec![0u8; pad]);
        p
    }

    #[test]
    fn parses_kexinit() {
        let p = build(
            "mlkem768x25519-sha256,curve25519-sha256",
            "ssh-ed25519,rsa-sha2-512",
            8,
        );
        let (kex, hk) = parse_kexinit_packet(&p).unwrap();
        assert_eq!(kex, ["mlkem768x25519-sha256", "curve25519-sha256"]);
        assert_eq!(hk, ["ssh-ed25519", "rsa-sha2-512"]);
        let probe = SshProbe {
            endpoint: String::new(),
            banner: String::new(),
            kex,
            host_keys: hk,
        };
        assert_eq!(probe.pq_kex(), ["mlkem768x25519-sha256"]);
    }

    #[test]
    fn both_sntrup761_names_are_pq() {
        let probe = SshProbe {
            endpoint: String::new(),
            banner: String::new(),
            kex: vec![
                "sntrup761x25519-sha512".into(),
                "sntrup761x25519-sha512@openssh.com".into(),
                "curve25519-sha256".into(),
            ],
            host_keys: Vec::new(),
        };
        assert_eq!(
            probe.pq_kex(),
            [
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com"
            ]
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_kexinit_packet(&[]).is_err());
        assert!(parse_kexinit_packet(&[200, 20, 1, 2]).is_err());
        let mut p = build("a", "b", 4);
        p[1] = 21;
        assert!(parse_kexinit_packet(&p).is_err());
        // name-list length pointing past the end
        let mut q = vec![0u8, SSH_MSG_KEXINIT];
        q.extend([0u8; 16]);
        q.extend(1000u32.to_be_bytes());
        assert!(parse_kexinit_packet(&q).is_err());
    }
}
