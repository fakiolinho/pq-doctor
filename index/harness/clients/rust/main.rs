// One HTTPS GET using rustls with its default provider and the test CA.
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::env;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--version") {
        println!("rustls 0.23 (aws-lc-rs)");
        return;
    }
    let url = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "https://subject:8443/cdn-cgi/trace".to_string());
    let rest = url.strip_prefix("https://").expect("https url");
    let (hostport, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().expect("port")),
        None => (hostport, 443),
    };
    let ca_path =
        env::var("PQ_INDEX_CA").unwrap_or_else(|_| "/pq-index/tls/tls.crt".to_string());
    let mut roots = RootCertStore::empty();
    let mut reader = BufReader::new(File::open(&ca_path).expect("open CA"));
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.expect("certificate")).expect("add certificate");
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(host.to_string()).expect("server name"),
    )
    .expect("connection");
    let tcp = TcpStream::connect((host, port)).expect("connect");
    let mut tls = StreamOwned::new(connection, tcp);
    write!(
        tls,
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, host
    )
    .expect("write request");
    let mut body = String::new();
    tls.read_to_string(&mut body).expect("read response");
    if !body.contains("kex=") {
        eprintln!("unexpected response: {body}");
        std::process::exit(1);
    }
    print!("{body}");
}
