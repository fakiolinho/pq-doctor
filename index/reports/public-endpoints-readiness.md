---
title: "On 28 December, 30 of 34 public TLS services are PQ ready; 90 of 291 measured cases are not"
description: "Dated snapshot of the 2026-12-28 nightly run: 30 public services negotiated X25519MLKEM768, while GitHub, GitHub API, Let's Encrypt ACME API and Ubuntu still negotiated X25519."
published_at: "2026-12-29"
status: verified
featured: true
products: []
cases: []
verification: "pq-doctor 0.63.0 nightly probes of 34 public TLS endpoints on 2026-12-28, plus OpenSSL 3.6.1 restricted-group checks for the four not-ready endpoints"
---

**Claim:** In the 2026-12-28 nightly run, 30 of 34 public TLS endpoints negotiated `X25519MLKEM768` by default and 4 negotiated classical `X25519`. Across the Post-Quantum Index, 90 of 291 measured transport cases are not PQ ready, with 200 ready and 1 partial. The four separate protocol-defined blockchain signing rows are excluded.

This report is a dated snapshot of the 2026-12-28 run. The [live public endpoints table](/endpoints/) shows the latest nightly run. The live table also includes Infura, whose mainnet RPC row remains Not PQ ready after region checks: completed TLS 1.3 handshakes in CI, us-west-2 and us-east-1 negotiated classical X25519, and TLS 1.3-only probes from Athens closed before ServerHello while Athens curl completed TLS 1.2 with classical prime256v1 ([transcript](/data/evidence/endpoints-infura-second-tool.json)).

## Result

The nightly probe contacted 34 public services from a GitHub Actions hosted runner with pq-doctor 0.63.0 on 2026-12-28. Of those, 30 are PQ ready by default with `X25519MLKEM768`; GitHub, GitHub API, Let's Encrypt ACME API and Ubuntu negotiated `X25519`.

| Endpoint | Target | Verdict | Key exchange |
|---|---|---|---|
| GitHub | `https://github.com` | Not PQ ready | X25519 |
| GitHub API | `https://api.github.com` | Not PQ ready | X25519 |
| Let's Encrypt ACME API | `https://acme-v02.api.letsencrypt.org` | Not PQ ready | X25519 |
| Ubuntu | `https://ubuntu.com` | Not PQ ready | X25519 |

The remaining 30 endpoints, including Cloudflare, AWS KMS, AWS S3, PyPI, npm, crates.io, Docker Hub, Google, Microsoft, Apple, Mozilla, Stripe, Slack, Zoom, Atlassian, Salesforce, Twilio, OpenAI, Anthropic, Hacker News, Wikipedia, Reddit, LinkedIn, HashiCorp Developer, Debian, Python, Node.js, Apache Software Foundation, Kubernetes and Post-Quantum Index, negotiated `X25519MLKEM768`.

For the four not-ready endpoints, an independent OpenSSL 3.6.1 `s_client` check confirmed classical `X25519` on the default handshake and rejected a client offering only `X25519MLKEM768` with TLS alert 40.

## Index totals

The published index dataset has 295 measured product cases: 200 PQ ready, 1 partly PQ ready and 94 not PQ ready. That total includes four protocol-defined blockchain signing rows; excluding them, the transport total used in the claim above is 90 not ready out of 291 cases. The one partial case is counted separately.

## Scope

These public endpoint results are live third-party services, not pinned artifacts, so an operator change can change a result. A different network path, edge, load balancer or region can negotiate a different group. The verdict grades transport key exchange only; certificates and signatures are reported separately on the endpoints page and are not part of the key-exchange verdict.

## Evidence

- [Public endpoints results](/endpoints/)
- [Machine-readable endpoints JSON](/data/endpoints.json)
- [OpenSSL 3.6.1 restricted-group transcript for the four negative endpoints](/data/evidence/endpoints-second-tool.json)
- [Index dataset](/data/v1/index.json)
