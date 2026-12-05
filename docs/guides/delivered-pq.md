# Measure real visitors

A server that *offers* ML-KEM only protects clients that support it too. Old Android devices, Java 8 services, embedded systems and many API clients fall back to classical key exchange **silently**: nothing errors, nothing logs a warning. A probe can't see that. Your access logs can.

```bash
pq-doctor logs /var/log/nginx/pq.log
```

```
┌────────────────────┬─────────────────┬────────────────────────────────┐
│ Layer              │ Status          │ Detail                         │
├────────────────────┼─────────────────┼────────────────────────────────┤
│ Post-quantum share │ 🟡 Partial      │ 91.4% of 182,330 TLS connections │
│   P-256            │ ❌ Not PQ       │ 2,114 connections              │
│   X25519           │ ❌ Not PQ       │ 13,560 connections             │
│   X25519MLKEM768   │ ✅ Post-quantum │ 166,656 connections            │
└────────────────────┴─────────────────┴────────────────────────────────┘
```

## Turn it on in nginx

nginx records the negotiated group in the `$ssl_curve` variable. Add it to a log format:

```nginx
log_format pq '$remote_addr [$time_local] "$request" $status $ssl_protocol $ssl_curve';
access_log /var/log/nginx/pq.log pq;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

You can also add `$ssl_curve` to your existing format: pq-doctor finds the group token anywhere on the line. It recognises names (`X25519MLKEM768`, `x25519`, `prime256v1`, ...) and the hex codes nginx prints for groups its OpenSSL can't name (`0x11ec` is X25519MLKEM768).

## Reading the numbers

- **High PQ share:** most of your clients are modern browsers or recent runtimes. Nothing to do.
- **A large `X25519` or `P-256` share:** find out who. Add `$http_user_agent` to the format and group by it. It's often your own integrations (a monitoring probe, a partner's Java client, a mobile SDK).
- **Behind Cloudflare or another CDN:** your origin's clients are the CDN's edge servers, so this measures the CDN-to-origin leg. Cloudflare prefers PQ to origins, so expect close to 100%. The visitor-to-edge leg is in Cloudflare Radar or your CDN's analytics.

## Options

| Flag | Effect |
|---|---|
| `--json` | `{lines, with_group, pq, groups: {name: count}}` |
| `--strict` | Exit 2 if any connection was classical |

Several files, including rotated ones:

```bash
pq-doctor logs /var/log/nginx/pq.log /var/log/nginx/pq.log.1
zcat /var/log/nginx/pq.log.*.gz > /tmp/pq-all.log && pq-doctor logs /tmp/pq-all.log
```

## Other servers

| Server | How to log the group |
|---|---|
| Apache | `%{SSL_CURVE}x` in `LogFormat` (mod_ssl with OpenSSL 3) (verify) |
| HAProxy | `%[ssl_fc_curve]` in `log-format` (verify) |
| Caddy, Traefik (Go) | No standard field yet. Probe them, and use logs from a proxy in front. |

Any log with the group name on the line works with `pq-doctor logs`.
