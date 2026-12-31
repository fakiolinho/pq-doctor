# PQ LAB security notes (threat model)

PQ LAB is a public, read-only test service. It accepts TLS connections and
returns information about the handshake that just happened. It does not read
request bodies, store visitor data, run an admin interface, or make outbound
connections.

## Assets and secrets

- **TLS private keys:** the Let's Encrypt public certificate key (ECDSA
  secp384r1, P-384 leaf) and the test CA intermediate keys live on the server,
  readable only by root and group `pq-lab` (0640). `/etc/pq-lab/config.toml`
  is 0640 root:pq-lab. No other secrets exist on the server.
- **Test CA root keys:** generated on the owner's machine by
  `lab/testca/init-ca.sh` and kept offline in `lab/testca/.ca/offline/`
  (gitignored). They are never copied to the server, committed, or sent to
  CI.
- **DNS API token:** created by the owner, scoped to the one zone, stored
  root-only in `/etc/pq-lab/cloudflare.ini` (0600). It is not in the repo or
  in CI.
- **Control plane:** no accounts, no database, no admin HTTP interface.
  Deployment is pull-based. On a `lab-v<semver>` tag from `main`, the `Lab`
  workflow builds the binary, signs `SHA256SUMS` with an Ed25519 key (private
  key only in the GitHub Actions repository secret `PQ_LAB_SIGNING_KEY`) and
  publishes the binary, `SHA256SUMS`, `SHA256SUMS.sig`, `TAG` and `COMMIT` to
  the public `lab-releases` branch. CI holds no cloud token or SSH key, and
  there is no push deploy workflow. On the server, `pq-lab-updater.timer` runs
  as the unprivileged `pq-lab-updater` user, verifies the signature against
  the public key `/etc/pq-lab/release-signing.pub.pem` and the binary checksum,
  and invokes the one root-owned helper `/usr/local/sbin/pq-lab-install`
  through a single sudoers rule. That helper only accepts regular,
  non-symlinked files staged under `/var/lib/pq-lab-updater/staging/<tag>`,
  copies them to a root-only directory and re-verifies signature and checksum
  itself. It installs, restarts, and rolls back if `/readyz` is not green
  within 60 s or `/version` does not report the installed tag and commit.
  The owner installs the timer, public key and signing secret; until then the
  owner deploys by hand. The signing private key is never on the server or in
  the repository.

## Test CA name constraints

Every test root and intermediate carries a critical `nameConstraints`
extension permitting only `.lab.postquantumindex.org` (production roots) or
`lab.postquantumindex.org` and its subdomains (dev CA, which also signs the
local dev front door). A leaf for any other domain signed by a test
intermediate is rejected by OpenSSL and Go. Trusting a test root therefore
cannot be used to impersonate any other site. Test roots are served at
`/roots/` with SHA-256 fingerprints over the DER-encoded certificate (not the
PEM text), key types for every root/intermediate/leaf, and committed under
`lab/testca/roots/`; the classical root/intermediate and public leaf are P-384.
The landing page, `/roots/` and the repository values are tested to agree.
Clients should trust a test root only for one request or process, not in
their system store. The dev CA is generated separately and is never the
production CA.

## Network exposure and abuse limits

- Only 443/tcp is public (Hetzner firewall; 22 limited to the owner). The
  service speaks TLS 1.3 only; unknown/missing SNI gets a fatal
  `handshake_failure` and never a default certificate.
- No outbound connections and no redirects. HTTP GET/HEAD only; request
  bodies are never read; other methods 405, other paths 404.
- Limits: 360 connections per 60 s per IPv4 address or IPv6 /64 prefix
  (in-memory, never logged; bucket map hard-capped at 4096 entries with
  oldest-first eviction), per-source concurrency cap 32, 2 s handshake
  timeout, 5 s total connection, 2,000 concurrent connections. `/healthz` and
  loopback are exempt from the rate budget. A first record over 16 KB,
  non-handshake first record, or malformed ClientHello is closed without a
  reply.
- Prometheus metrics bind to 127.0.0.1 only, never the public listener.
- The systemd unit runs as `pq-lab` with `NoNewPrivileges`, `ProtectSystem=
  strict`, `PrivateTmp`, and only `CAP_NET_BIND_SERVICE`. `/readyz` fails if
  any public leaf key is under 384 bits.
- `lab/` forbids unsafe code (`#![forbid(unsafe_code)]`). OpenSSL and tokio
  are the memory-safe boundaries; certificates and private keys are loaded
  and validated at startup and on reload; a missing/bad certificate refuses
  to start or leaves the old context and makes `/readyz` red.

## Deliberate HTTP choices

- **HSTS on the base hostname only.** `Strict-Transport-Security` is sent only
  by `lab.postquantumindex.org`, without `includeSubDomains`. This is
  deliberate: the test endpoints are a lab, and the wildcard hostnames must
  not pin a browser or a local client stack for a parent domain.
- **HTTP/1.1 only over TLS 1.3.** The ALPN callback explicitly selects
  `http/1.1` when offered and never selects `h2`; HTTP/2 is not served. Every
  response uses `Connection: close`. Port 80 is closed by design; there is no
  plaintext redirect.
- **Test roots are never for system trust stores.** They carry critical name
  constraints for `lab.postquantumindex.org`; the landing page and `/roots/`
  say so in plain words and warn against adding them system-wide.

## Privacy and logging

No IP addresses, ClientHello contents, fingerprints, user agents or request
bodies are stored on disk. Structured journald logs contain only time,
endpoint, status, duration and handshake outcome. One aggregate counters
file is flushed hourly (per-endpoint completed/failed handshakes, hellos
offering a hybrid group, hellos offering ML-DSA). `/privacy.txt` states this
to visitors. Self-probe status is the only other runtime file and contains
only probe results/timestamps.

## Availability and failure modes

The service is small and stateless apart from counters. A crash restarts via
systemd (`Restart=always`); graceful shutdown stops accepting and finishes
open handshakes within 5 s. Certificate reload does not drop open
connections. `/readyz` fails closed on certificates close to expiry (7 days
or fewer), an OpenSSL below 3.5, or a counters file that cannot be written.
The nightly external workflow probes every hostname with pq-doctor and opens
an issue on failure.

## Out of scope

PQ LAB v1 tests one server stack in one location. A pass here is a pass
against this server, not a guarantee about another server, CDN, proxy or
network path. Mutual TLS (A5) is the next milestone after lab-v0.2.0. The service is read-only by design and
does not accept uploads or user content; WebSocket, HTTP/2 and HTTP/3 are
not offered (HTTP/1.1 only over TLS 1.3).

Report a vulnerability privately through
<https://github.com/fakiolinho/pq-doctor/security/advisories/new>; see
`/.well-known/security.txt`.
