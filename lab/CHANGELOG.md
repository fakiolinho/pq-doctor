# pq-lab changelog

Behaviour changes, newest first. A behaviour change is a new hostname or an
entry here, never silent.

## 0.1.0

### 0.1.0 fixes

- Exposed examples now come from the Debian 13 / OpenSSL 3.5 build, never a
  developer machine. `/readyz` no longer includes filesystem paths.
- OpenAPI: `info.contact`, real schemas for `/openapi.json` and
  `/postman.json`, distinct 404/405/429 examples, and base-only paths document
  the 404 returned on the other seven hostnames. Added `/llms.txt`, direct
  `/roots/<root>.pem` downloads, and embedded landing assets.
- Rate limit: 360 connections per 60 s keyed by IPv4 address or IPv6 /64;
  bucket map has a hard 4096-entry cap with oldest-first eviction; loopback
  and `/healthz` are exempt; per-source concurrency cap 32. `Retry-After` is
  stated on the landing page and in docs.
- Deployment: only `lab-v<semver>` tagged artifacts deploy; `/version` reports
  the tag; SSH uses the restricted `pq-lab-deploy` forced-command key.
- K3 reports `not_triggered` with a one-line reason in `check_notes` when the
  client did not send a hybrid in supported_groups with a classical-only key
  share.
- Landing page: live "Your handshake" result, per-hostname copy-paste
  commands, root trust block with PEM downloads and name constraints, check
  explanations, Post-Quantum Index branding, port 80/HTTP2 notes. Added the
  Post-Quantum Index mark/favicon, sponsor links/card, full footer and
  responsive mobile layout; `/assets/mark.svg` and
  `/assets/hammer-control.svg` are served on the base hostname. The API docs
  page carries the same branding, sponsor link and footer. Hostname command
  blocks have Copy buttons and lightweight shell syntax highlighting.

- First public endpoint set: `lab`, `hello`, `pq-only`, `classical`, `mldsa44`,
  `mldsa65`, `mldsa87` and `mixed` under `lab.postquantumindex.org`.
- TLS 1.3 only on every hostname. Unknown or missing SNI receives a fatal
  handshake_failure alert and never a default certificate.
- `hello` and `lab` offer hybrids first, then pure ML-KEM, then classical groups.
  `pq-only` accepts only PQ and hybrid groups. `classical` is the negative
  control. `mldsa87` offers only SecP384r1MLKEM1024 and MLKEM1024.
- Handshake JSON reports K1, K2, K3, K4, A1, A2, A3 and A6 at the hosts that
  can decide them. On the ML-DSA and mixed hosts, receiving the JSON is the A2
  or A3 pass.
- No request bodies are read; no visitor addresses or ClientHello contents are
  stored. Only aggregate counters are kept, flushed hourly to one file.
