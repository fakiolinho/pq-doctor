# pq-doctor

Is this server post-quantum, layer by layer?

`pq-doctor` is a single binary you run **on the host**. It checks what the box offers and what it negotiates for each layer, and prints one table:

```
┌──────────────────────────┬─────────────────┐
│ Layer                    │ Status          │
├──────────────────────────┼─────────────────┤
│ System OpenSSL           │ ✅ Post-quantum │
│ HTTPS on this box (:443) │ ✅ Post-quantum │
│ nginx config             │ ❌ Not PQ       │
│ SSH server (:22)         │ ✅ Post-quantum │
│ SSH client (outbound)    │ ✅ Post-quantum │
│ curl outbound            │ ✅ Post-quantum │
│ PHP outbound (curl ext)  │ ✅ Post-quantum │
│ PostgreSQL (:5432)       │ ❌ Not PQ       │
└──────────────────────────┴─────────────────┘
```

That is a real run on Debian 13 (OpenSSL 3.5, OpenSSH 10): see [`e2e/Dockerfile.debian`](e2e/Dockerfile.debian). PostgreSQL 17 stays classical even on OpenSSL 3.5, because PQ groups only work through `ssl_groups` in PostgreSQL 18+. The nginx row is red because one server block pins `ssl_ecdh_curve prime256v1`.

"Post-quantum" here means **key exchange**: hybrid ML-KEM such as `X25519MLKEM768` or `mlkem768x25519-sha256`. That protects against harvest-now-decrypt-later. Certificates and SSH host keys are still classical almost everywhere, and every row says which signature scheme it saw.

## What it checks

| Layer | How |
|---|---|
| HTTPS on this box | Two TLS handshakes to `127.0.0.1:443`: one offering only PQ groups, one offering the usual mix with PQ first. |
| nginx | `nginx -V` (linked OpenSSL) and `nginx -T` (`ssl_ecdh_curve` pins). Reading the config needs root. |
| SSH server | Reads the server's KEXINIT, which is sent in the clear before authentication, and lists the PQ key exchanges offered. |
| SSH client | `ssh -V`. OpenSSH 9.0+ offers sntrup761, 9.9+ offers ML-KEM. |
| curl, PHP, Node.js, Python | Each runtime fetches `https://pq.cloudflareresearch.com/cdn-cgi/trace`, which echoes the group it negotiated (`kex=`). With `--offline`, the result is inferred from the TLS library version instead. |
| Java | `java -version`. JDK 27+ enables X25519MLKEM768 by default (JEP 527). |
| cloudflared, Tailscale | Version, plus what each protects. Tailscale's WireGuard data plane is not PQ yet, per Tailscale's docs. |
| PostgreSQL, Redis, SMTP | TLS handshakes via the PostgreSQL SSLRequest, directly on the Redis TLS port, and via SMTP STARTTLS on 25/587. |
| MySQL/MariaDB | Detected only for now. |

Certificates are not validated, because the tool has to work against `127.0.0.1` and self-signed origins. Handshake signatures still are.

## Usage

```sh
# Audit this host (run as root to read nginx config)
pq-doctor
pq-doctor --offline          # no outbound requests; infer from versions
pq-doctor --json             # machine-readable
pq-doctor --strict           # exit 2 if any layer is not PQ (for CI / cron)

# Probe other endpoints
pq-doctor probe example.com ssh://git.example.com postgres://db.internal smtp://mx.example.com:587

# What real visitors negotiated: add $ssl_curve to an nginx log_format, then
pq-doctor logs /var/log/nginx/pq.log
```

A server that *offers* PQ isn't proof that visitors *use* it, because a client without PQ support silently falls back. The `logs` mode counts what real connections negotiated:

```nginx
log_format pq '$remote_addr [$time_local] "$request" $status $ssl_protocol $ssl_curve';
access_log /var/log/nginx/pq.log pq;
```

## Network use

Every probe pq-doctor runs is a handshake: it never authenticates, sends a request body, or changes configuration. The host audit contacts `pq.cloudflareresearch.com` once per runtime to see what it negotiates; `--offline` turns that off.

## Build

```sh
cargo build --release      # needs a C compiler for aws-lc-rs
```

## License

MIT
