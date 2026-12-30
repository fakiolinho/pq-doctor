# Post-quantum-only HTTPS requests

!!! warning "Unreleased"
    `pq-doctor http` is in `main` and will ship in the next release; the latest published release (0.64.0) does not include this command yet.

`pq-doctor http` sends one HTTPS request that never leaves the machine unless TLS 1.3 completes with a post-quantum key-exchange group and the certificate is verified. No request line, header or body is written before then, and there is no classical fallback. Reference: [`pq-doctor http`](../reference/http.md).

## Check whether an API accepts a PQ-only client

A successful response prints the body to stdout and one summary line to stderr:

<!-- http-live-example: exit=0; stderr_contains=pq: X25519MLKEM768 · TLS 1.3 -->
```bash
pq-doctor http https://postquantumindex.org/ -I
```

Exit 0 means the server negotiated one of the allowed post-quantum groups. Exit 2 means it refused post-quantum key exchange and nothing was sent. Use `--json` in scripts and `-v` to see the offered groups, selected group, certificate subject and headers (secrets are redacted).

## Send a POST so the body never travels over classical key exchange

<!-- http-live-example: exit=0; stderr_contains=POST 405 -->
```bash
printf '%s' '{"event":"deploy"}' | pq-doctor http https://postquantumindex.org/ \
  -X POST -d @- -H 'Content-Type: application/json'
```

The body is read before connecting. If the server refuses post-quantum key exchange, exit code 2 is returned and the failure says `nothing. No headers or body left this machine.` `-d @-` reads stdin; `PUT`, `DELETE` and `OPTIONS` bodies work the same way. A user-supplied header replaces the default of the same name.

## Use it in CI as a gate

Exit 2 is a PQ refusal, exit 3 is another TLS failure (certificate, name or missing TLS 1.3), exit 4 is an HTTP status 400 or above with `--fail`, and exit 1 is a usage, network, timeout or redirect failure. A job that fails when a dependency endpoint stops negotiating post-quantum:

```yaml
name: PQ dependency gate
on: [push, schedule]
jobs:
  pq-http:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
      - run: |
          curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
          pq-doctor http https://postquantumindex.org/ --fail
          test "$(pq-doctor http https://postquantumindex.org/ --json | jq -r .pq)" = true
```

Without `--fail`, a 4xx or 5xx body is still printed and the command exits 0. With `--fail`, the command exits 4 and prints no body.

## Talk to an internal service with a private CA

<!-- http-local-example: sni_and_private_ca_work_and_name_check_is_enforced -->
```bash
pq-doctor http https://10.0.0.7:8443/health \
  --cacert internal-ca.pem --sni api.internal.example
```

`--cacert` replaces the built-in web roots with the PEM anchors in that file; certificate verification cannot be disabled. On a redirect, `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when the next hop has a different origin (scheme, host or port). `--sni` sets the SNI and the name checked against the certificate without changing the host connected to. The certificate name must match either the URL host or `--sni`.

## What to do when a host refuses

Run `pq-doctor probe host` to see which groups the server supports, and look the service up in the [public endpoints index](https://postquantumindex.org/endpoints/). With `--online`, a PQ refusal also appends the measured endpoint row when the host is listed, or points to that page. Without `--online`, no extra network request is made.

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

## FAQ

**Why did a site that works in my browser fail here?**

Your browser can fall back to classical key exchange such as X25519. `pq-doctor http` offers only post-quantum groups and never falls back, so a server that works in a browser can still refuse this connection. The failure says nothing was sent.

**Is my certificate post-quantum?**

No. `pq-doctor http` verifies certificates and signatures as usual; on almost every public server they are still classical. See the [signature guide](signatures.md).

**Why no `--insecure`?**

A post-quantum handshake to the wrong server would still send your request to the wrong server. Certificate verification is always on; use `--cacert` for a private CA or `--sni` for a different certificate name.

**Why does a 302 on POST stop instead of following?**

A 302 or 301 can turn a POST into a GET, silently dropping the body. Follow redirects explicitly with the right status, or repeat the intended request against the `Location` shown in the failure. 303 and 307/308 are followed by `-L` with their standard method rules.

**Why no retries?**

A retry after a request was written could duplicate an action such as a payment or deployment. The failure tells you whether bytes left the machine; check the resource before repeating.

**How is this different from `curl --curves X25519MLKEM768`?**

`curl` can do the post-quantum key exchange. `pq-doctor http` adds the verified "nothing was sent" report, enforces post-quantum key exchange on every redirect hop before sending to it, provides stable exit codes and JSON for automation, and ensures the request writer cannot run before the certificate is verified.

## Check a public host now

The index's own site negotiates post-quantum key exchange, so a HEAD request succeeds. GitHub was measured as classical-only in the index on 2026-12-30, so a PQ-only request exits 2 and leaves everything on this machine (dated claim; the live check is opt-in with `scripts/check_http_docs.py --live`):

<!-- http-live-example: exit=0; json_schema=http -->
```bash
pq-doctor http https://postquantumindex.org/ --json
```

<!-- http-live-example: exit=2; stderr_contains=did not negotiate post-quantum key exchange -->
```bash
pq-doctor http https://github.com/
```
