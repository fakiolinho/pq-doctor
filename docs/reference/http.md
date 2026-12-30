# `pq-doctor http`

!!! warning "Unreleased"
    `pq-doctor http` is in `main` and will ship in the next release; the latest published release (0.64.0) does not include this command yet.

Send an HTTPS request that requires post-quantum key exchange.

Requires post-quantum key exchange. Certificates and signatures are still classical on almost every public server and are verified as usual.

## What it guarantees

`pq-doctor http` sends no request line, header or body until TLS 1.3 has completed with an allowed post-quantum key-exchange group **and** the server certificate has been verified against the trust roots. The connection state is explicit — `Connecting → Handshaking → Verified(group) → RequestWritten(bytes) → ResponseRead` — and the request writer takes the `Verified` state as an argument, so code that writes before verification does not compile. If the server will not negotiate a post-quantum group, nothing is sent, and there is no classical fallback; TLS 1.2 is never attempted.

What it does not guarantee:

- **Post-quantum certificates.** Certificate keys and signatures are verified as usual with classical algorithms; authentication is not post-quantum. See the [signature guide](../guides/signatures.md).
- **Anonymity.** The TLS connection still exposes the server name and your network addresses.
- **Protection after the server receives the data.** The guarantee is about what leaves this machine; once a verified server receives the request, its own logging and storage rules apply.

## Synopsis

```
pq-doctor http [OPTIONS] <URL>
```

## Options

| Flag | Argument | Default | What it does |
|---|---|---|---|
| `<URL>` | URL | required | HTTPS URL to request. A URL with no scheme is treated as `https://`; an explicit `http://` URL is rejected before any socket opens. Default port 443. |
| `-X, --request` | METHOD | `GET` (or `POST` with `-d`) | Request method: `GET`, `HEAD`, `POST`, `PUT`, `DELETE` or `OPTIONS`. Case-insensitive on input, sent upper case. |
| `-I, --head` | | off | Shorthand for `-X HEAD`. Cannot be combined with `-X`. |
| `-d, --data` | DATA | none | Request body as given; `@FILE` reads bytes unchanged from a file; `@-` reads stdin. With `-d` and no `-X`, the method is `POST`. |
| `-H, --header` | `K: V` | defaults | Extra request header, repeatable. Replaces a default header of the same name. CR or LF in a name or value is a usage error. |
| `-L, --location` | | off | Follow redirects (at most 10 hops). |
| `--groups` | LIST | `X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024` | Comma-separated post-quantum groups to offer, in preference order. Classical names are rejected at parse time. |
| `--cacert` | FILE | built-in web roots | PEM trust anchors used **instead of** the web roots, for a private CA. |
| `--sni` | NAME | URL host | SNI and certificate name instead of the URL host. |
| `--connect-timeout` | S | `10` | Seconds to wait for the TCP connection. |
| `--max-time` | S | `60` | Maximum seconds for the whole request, including handshakes, redirects and response reading. |
| `--fail` | | off | Exit 4 when the HTTP response status is 400 or above. Without it, 4xx/5xx still prints the body and exits 0. |
| `--json` | | off | Print a JSON result object to stdout instead of the body (an output option). The exit code is unchanged. |
| `-o, --output` | FILE | stdout | Write the response body to FILE instead of stdout. |
| `--online` | | off | On a PQ refusal only, allow one lookup in the public endpoints dataset; without `--online` no extra network request is made. |
| `-v, --verbose` | | off | Print offered groups, selected group, certificate subject and signature algorithms, request line, request header names and values, and response headers to stderr. `Authorization`, `Cookie` and `Proxy-Authorization` values print as `<redacted>`. With `-X OPTIONS`, the `Allow` header is also printed. |
| `--color` | auto/always/never | `auto` | Controls colour and the failure marker, following the global option. |

## Allowed groups

| Name | Kind | In the default list |
|---|---|---|
| `X25519MLKEM768` | hybrid | yes |
| `SecP256r1MLKEM768` | hybrid | yes |
| `SecP384r1MLKEM1024` | hybrid | yes |
| `MLKEM768` | pure | no |
| `MLKEM1024` | pure | no |

Any other name, including every classical group, is rejected at parse time with `http only accepts post-quantum groups`.

## Methods

| Method | Body allowed | Redirect behaviour |
|---|---|---|
| `GET` | no | Follows 301, 302, 303, 307 and 308 with `-L`. |
| `HEAD` | no | Follows 301, 302, 303, 307 and 308 with `-L`; never waits for a body. |
| `POST` | yes | 303 becomes GET without body; 307/308 replay POST and body; 301/302 stop unless `-L` is not used. |
| `PUT` | yes | 303 becomes GET without body; 307/308 replay PUT and body; 301/302 stop. |
| `DELETE` | yes | 303 becomes GET without body; 307/308 replay DELETE and body; 301/302 stop. |
| `OPTIONS` | yes | 303 becomes GET without body; 307/308 replay OPTIONS and body; 301/302 stop. |

## Redirect rules

| Status | What happens | Why |
|---|---|---|
| 303 | Follow with `GET` and no body. | The redirect explicitly changes the method to a safe retrieval. |
| 307, 308 | Follow with the same method and same body. | These statuses require preserving the method and body. |
| 301, 302 | Follow only for `GET` or `HEAD`; for any other method stop with exit 1 and name the `Location`. | Changing a body-bearing request into a GET can silently drop data or repeat it unexpectedly. |
| Any redirect to `http://` | Fail with exit 1 and name the hop. | Every hop must use HTTPS and reach the verified post-quantum state before its request is written. |
| More than 10 hops | Fail with exit 1. | Bound the chain and avoid loops. |

Every hop is verified independently. When the next hop is a different origin (scheme, host or port), `Authorization`, `Cookie` and `Proxy-Authorization` are dropped. A request is never retried automatically.

## Exit codes

<!-- HTTP-EXIT-CODES:START -->
| Code | Meaning | Was anything sent |
|---|---|---|
| 0 | request completed; a post-quantum group was negotiated on every hop | the request was sent |
| 1 | usage error, DNS failure, timeout, I/O error, redirect not followed | nothing or only earlier hops, as the failure says |
| 2 | server refused post-quantum key exchange; nothing was sent to it | nothing |
| 3 | TLS failed for another reason (certificate, name, TLS 1.3 unsupported) | nothing |
| 4 | HTTP status 400 or above, only with --fail | the request was sent |
<!-- HTTP-EXIT-CODES:END -->

## When it fails

Every failure prints one line beginning with `✗` (or `error:` when stderr is not a terminal, `NO_COLOR` is set, or `--color never` is used), then aligned detail lines that apply. `sent:` is always present and comes from the application-byte counter: it says whether nothing left the machine, whether the request was sent, or whether bytes went only to earlier hops. No stack trace or Rust error chain is printed. With `--json`, the same failure is also printed as a JSON object on stdout; nothing else is printed to stdout on failure.

<!-- HTTP-FAILURES:START -->
### PQ refused (exit 2)

The server would not select any post-quantum key-exchange group, so the handshake stopped before any HTTP request was written. Run `pq-doctor probe github.com` to see what the server supports, or see https://postquantumindex.org/endpoints/ for measured services.

```text
✗ github.com did not negotiate post-quantum key exchange
  offered:  X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
  server:   HandshakeFailure (alert 40)
  sent:     nothing. No headers or body left this machine.
  next:     pq-doctor probe github.com   to see what it does support
```

### Redirect hop refuses PQ (exit 2)

A redirect sent the request to another host that refused post-quantum key exchange; no request bytes reached that hop. Run `pq-doctor probe legacy.example.com` to check what it supports.

```text
✗ hop 2 (legacy.example.com) did not negotiate post-quantum key exchange
  hop 1:    example.com · X25519MLKEM768 · 302
  sent:     your GET body went to hop 1 only. Nothing was sent to hop 2.
  next:     pq-doctor probe legacy.example.com
```

### Certificate invalid or name mismatch (exit 3)

The post-quantum key exchange completed, but the certificate was not valid for the requested name, so the request was never written. Use `--sni <name>` if the certificate is for another name, or `--cacert <file>` for a private CA.

```text
✗ wrong.example.com: certificate not valid for this name
  key exchange: X25519MLKEM768 was negotiated
  sent:     nothing. The request is only sent after the certificate is
            verified.
  next:     --sni <name> if the name differs, or --cacert <file> for a
            private CA
```

### Untrusted certificate issuer (exit 3)

The post-quantum key exchange completed, but the certificate chain is not rooted in the public trust store, so the request was never written. Pass the private CA certificate with `--cacert <file>`; there is no flag to skip verification.

```text
✗ internal.example.com: certificate issuer is not trusted
  key exchange: X25519MLKEM768 was negotiated
  sent:     nothing. The request is only sent after the certificate is
            verified.
  next:     --cacert <file> for a private CA
```

### Other certificate failure (exit 3)

The post-quantum key exchange completed, but certificate validation failed, so the request was never written. Check the certificate and the trust store, or use `--cacert <file>` for a private CA.

```text
✗ expired.example.com: certificate is not valid
  key exchange: X25519MLKEM768 was negotiated
  sent:     nothing. The request is only sent after the certificate is
            verified.
```

### TLS 1.3 not supported (exit 3)

The server does not negotiate TLS 1.3, which TLS post-quantum key exchange requires, so no request was written. Upgrade or enable TLS 1.3 on the server; the command never falls back to TLS 1.2.

```text
✗ tls12.example.com does not support TLS 1.3
  Post-quantum key exchange needs TLS 1.3.
  sent:     nothing. No headers or body left this machine.
```

### Network failure before the request (exit 1)

The TCP connection was refused before TLS began, so no request bytes left the machine. Check the host, port and whether the server is listening.

```text
✗ 127.0.0.1:4443: connection refused
  sent:     nothing. No headers or body left this machine.
```

### DNS failure before the request (exit 1)

The host name could not be resolved, so no connection or request was made. Check the spelling of the host name and DNS configuration.

```text
✗ no-such-host.invalid: DNS lookup failed
  sent:     nothing. No headers or body left this machine.
```

### Timeout before the request (exit 1)

The connection or TLS handshake did not finish before the timeout, so no request was written. Raise `--connect-timeout` or `--max-time`, or check the network path.

```text
✗ slow.example.com: timed out after 10s
  sent:     nothing. No headers or body left this machine.
```

### Failure after the request was written (exit 1)

The verified TLS connection closed after the request bytes were written, so the server may have acted on the request. Check the resource before repeating; pq-doctor never retries automatically.

```text
✗ api.example.com: connection closed while reading the response
  key exchange: X25519MLKEM768
  sent:     your POST request and 12 byte body were sent. The server
            may have acted on it.
  next:     check the resource before repeating. pq-doctor does not retry.
```

### Redirect not followed (exit 1)

A 301 or 302 response to a non-GET/HEAD method was not followed, because the method or body could change. Repeat the request against the Location if that is intended.

```text
✗ example.com: 302 redirect on POST not followed
  sent:     your POST request and 12 byte body were sent to example.com.
  next:     repeat the request against https://example.com/other if intended
```

### Redirect to http:// refused (exit 1)

A redirect pointed at plain HTTP, so the next hop was refused before any socket was opened. Use an HTTPS URL for the redirect target.

```text
✗ hop 2 (plain.example.com): redirect to http://plain.example.com/ is not allowed; every hop must use HTTPS
  hop 1:    example.com · X25519MLKEM768 · 302
  sent:     your GET body went to hop 1 only. Nothing was sent to hop 2.
```

### Too many redirects (exit 1)

The redirect chain exceeded the maximum of 10 hops, so no further hop was contacted. Fix the redirect loop or pass the final URL directly.

```text
✗ loop.example.com: too many redirects (maximum 10 hops)
  hop 1:    example.com · X25519MLKEM768 · 302
  sent:     your GET body went to hop 1 only. Nothing was sent to hop 2.
```

### HTTP status with --fail (exit 4)

The request was sent over a verified post-quantum connection, but the response status was 400 or above and --fail was given. Check the HTTP response and the resource; the body is not printed when --fail turns it into a failure.

```text
✗ api.example.com: HTTP 500
  key exchange: X25519MLKEM768
  sent:     your POST request and 12 byte body were sent.
```

### Other network failure before the request (exit 1)

The TCP connection failed before TLS began, so no request bytes left the machine. Check the host, port and network path.

```text
✗ example.com: connection failed
  sent:     nothing. No headers or body left this machine.
```

### Other TLS failure (exit 3)

The TLS handshake failed before certificate verification finished, so no request bytes left the machine. Check the server's TLS configuration and the selected TLS library.

```text
✗ example.com: TLS handshake failed
  sent:     nothing. No headers or body left this machine.
```

### No allowed post-quantum group negotiated (exit 3)

The handshake completed without selecting one of the post-quantum groups the command offered, so the request was not written. Check the server's TLS group configuration; pq-doctor only accepts the listed post-quantum groups.

```text
✗ example.com: did not negotiate an allowed post-quantum group
  offered:  X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
  server:   selected X25519
  sent:     nothing. No headers or body left this machine.
```
<!-- HTTP-FAILURES:END -->

## JSON output

`--json` prints this object on stdout instead of the response body, with the same exit code:

```json
{
  "url": "https://postquantumindex.org/",
  "final_url": "https://postquantumindex.org/",
  "method": "GET",
  "hops": [
    {
      "host": "postquantumindex.org",
      "method": "GET",
      "group": "X25519MLKEM768",
      "tls_version": "TLS 1.3",
      "cipher": "TLS13_AES_256_GCM_SHA384",
      "status": 200,
      "request_body_bytes": 0
    }
  ],
  "pq": true,
  "error": null
}
```

A failure replaces `error` with an object and sets `pq` to whether the connection negotiated post-quantum key exchange:

```json
{
  "url": "https://github.com/",
  "final_url": "https://github.com/",
  "method": "GET",
  "hops": [],
  "pq": false,
  "error": {
    "kind": "pq_refused",
    "detail": "did not negotiate post-quantum key exchange",
    "bytes_sent": 0,
    "hop": 1
  }
}
```

`error.kind` is one of `pq_refused`, `tls`, `certificate`, `network`, `timeout`, `redirect`, `http_status` or `usage`. `hops` lists every completed hop: `host`, `method`, `group`, `tls_version`, `cipher`, `status` and `request_body_bytes`. The object is defined as `$defs.http` (title `http`) in [`report.schema.json`](report.schema.json).

## Limits

- **HTTP/1.1 only.** Servers that require HTTP/2 answer 4xx or close. Workaround: use an HTTP/1.1 endpoint or another client. Upgrade path: ALPN `h2` with an HTTP/2 crate.
- **Response body has no size cap other than `--max-time`.** Workaround: use a server-side limit or pipe through a size-limiting consumer. Upgrade path: `--max-filesize`.
- **No proxy support.** Workaround: use a direct connection or an external tunnel. Upgrade path: `HTTPS_PROXY` with `CONNECT`.
- **Request body is buffered in memory.** The ceiling is available RAM. Upgrade path: stream from a file with a known length.

Each limit is marked with a `ponytail:` comment in `src/http.rs`.

## Not supported

Cookie jar, multipart forms, HTTP/2, HTTP/3, proxies, client certificates, compression, `--insecure`, automatic retries, and any method other than `GET`, `HEAD`, `POST`, `PUT`, `DELETE` and `OPTIONS`.
