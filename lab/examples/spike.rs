//! Throwaway spike server (section 2): tokio + openssl 3.5+, TLS 1.3 only.
//! Proves: X25519MLKEM768 negotiation, an all ML-DSA-65 chain signing
//! CertificateVerify with ML-DSA-65, and per-SNI certificate + group
//! restrictions. The SNI is read from the first TLS record with pq-doctor's
//! parser before the handshake, then the matching context is used directly.
//!
//! cargo run -p pq-lab --example spike -- --port 9443 \
//!   --public-cert ... --public-key ... \
//!   --mldsa65-cert ... --mldsa65-key ... \
//!   --mldsa87-cert ... --mldsa87-key ...

use std::sync::Arc;

use openssl::ssl::{
    AlpnError, Ssl, SslContext, SslContextBuilder, SslFiletype, SslMethod, SslVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HELLO_GROUPS: &str =
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:x25519:secp256r1:secp384r1";
const CNSA_GROUPS: &str = "SecP384r1MLKEM1024:MLKEM1024";
const HANDSHAKE_FAILURE: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

fn build_ctx(cert: &str, key: &str, groups: &str, sigalgs: &str) -> Arc<SslContext> {
    let mut b = SslContextBuilder::new(SslMethod::tls_server()).expect("tls_server");
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_ciphersuites(
        "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
    )
    .unwrap();
    b.set_groups_list(groups).unwrap();
    b.set_sigalgs_list(sigalgs).unwrap();
    b.set_certificate_chain_file(cert).unwrap();
    b.set_private_key_file(key, SslFiletype::PEM).unwrap();
    b.check_private_key().unwrap();
    b.set_alpn_select_callback(|_, client| {
        if client.windows(8).any(|w| w == b"http/1.1") {
            Ok(b"http/1.1")
        } else {
            Err(AlpnError::NOACK)
        }
    });
    Arc::new(b.build())
}

fn arg(args: &[String], name: &str) -> String {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .unwrap_or_else(|| panic!("missing {name}"))
        .clone()
}

async fn read_first_record(stream: &mut tokio::net::TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await.ok()?;
    if header[0] != 0x16 {
        return None;
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 16 * 1024 {
        return None;
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.ok()?;
    let mut raw = header.to_vec();
    raw.extend_from_slice(&body);
    Some((raw, body))
}

fn sni_from_record(body: &[u8]) -> Option<String> {
    // Handshake header: type 1, 24-bit length, then the ClientHello body.
    if body.len() < 4 || body[0] != 1 {
        return None;
    }
    let len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
    let hello = body.get(4..4 + len)?;
    pq_doctor::parser::parse_client_hello(hello)?.sni
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = arg(&args, "--port").parse().unwrap();
    let public = build_ctx(
        &arg(&args, "--public-cert"),
        &arg(&args, "--public-key"),
        HELLO_GROUPS,
        "ecdsa_secp256r1_sha256",
    );
    let mldsa65 = build_ctx(
        &arg(&args, "--mldsa65-cert"),
        &arg(&args, "--mldsa65-key"),
        HELLO_GROUPS,
        "ML-DSA-65",
    );
    let mldsa87 = build_ctx(
        &arg(&args, "--mldsa87-cert"),
        &arg(&args, "--mldsa87-key"),
        CNSA_GROUPS,
        "ML-DSA-87",
    );
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    eprintln!("spike listening on 127.0.0.1:{port}");
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let public = public.clone();
        let mldsa65 = mldsa65.clone();
        let mldsa87 = mldsa87.clone();
        tokio::spawn(async move {
            let Some((raw, body)) = read_first_record(&mut stream).await else {
                return;
            };
            let ctx = match sni_from_record(&body).as_deref() {
                Some("hello.lab.postquantumindex.org") | Some("lab.postquantumindex.org") => public,
                Some("mldsa65.lab.postquantumindex.org") => mldsa65,
                Some("mldsa87.lab.postquantumindex.org") => mldsa87,
                _ => {
                    let _ = stream.write_all(HANDSHAKE_FAILURE).await;
                    return;
                }
            };
            // Replay the bytes we read, then hand the untouched stream to OpenSSL.
            let mut replay = Vec::with_capacity(raw.len());
            replay.extend_from_slice(&raw);
            let stream = PrefixedStream {
                prefix: replay,
                pos: 0,
                inner: stream,
            };
            let ssl = Ssl::new(&ctx).unwrap();
            let mut tls = match tokio_openssl::SslStream::new(ssl, stream) {
                Ok(s) => s,
                Err(_) => return,
            };
            if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                return;
            }
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf).await;
            let body = b"ok\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.shutdown().await;
        });
    }
}

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: tokio::net::TcpStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
