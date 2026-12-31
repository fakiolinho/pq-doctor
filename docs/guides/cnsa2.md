# CNSA 2.0 (`--profile cnsa2`)

NSA's Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) names **ML-KEM-1024** for key establishment and **ML-DSA-87** for signatures. The default pq-doctor verdict counts any ML-KEM key exchange as PQ ready, so X25519MLKEM768, today's common hybrid, passes. `--profile cnsa2` is strict. Under it, a row is PQ ready only when it meets CNSA 2.0 key establishment the way NSA's own protocol profiles state it. Every other row is **not PQ ready**, with the reason, so `--strict` fails it. Hybrids such as SecP384r1MLKEM1024 and ML-KEM-768 don't count. A row pq-doctor can't test is **unknown**: never a guess, in either direction.

```sh
pq-doctor probe api.example.com --profile cnsa2
pq-doctor k8s --profile cnsa2 --strict               # a CI gate
pq-doctor scan --profile cnsa2 --json -o cnsa2.json
```

`--profile` works on every command that judges rows: `scan`, `heal`, `probe`, `docker`, `image`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `pcap`, `app` and `logs`. The default is `--profile pq`, which gives the usual verdicts. `merge` keeps each report's verdicts, so it has no `--profile`. A fleet report's `profile` is the reports' profile when they all share one, or `mixed`.

!!! warning "Not a certification"
    pq-doctor checks one thing: whether key establishment meets CNSA 2.0. It doesn't validate a product against CNSA 2.0 or any NSA profile. It doesn't check that the implementation is validated (FIPS 140-3 / CMVP), or the symmetric algorithms and hashes (AES-256, SHA-384/512). Signatures are listed, not judged (see [below](#signatures)). Use the report as evidence of what was negotiated, not as compliance.

## What it checks

Each rule quotes the profile it comes from (see [Sources](#sources)):

| Row | PQ ready under `cnsa2` | Not PQ ready | Unknown |
|---|---|---|---|
| TLS probe (`probe`, `k8s`, `scan`'s local ports, ...) | The server accepts **pure ML-KEM-1024** (`MLKEM1024`, 0x0202) on TLS 1.3, **and selects it** when a client offers it first among other groups. The TLS profile, section 7.2.1: "A CNSA TLS server MUST select ML-KEM-1024 if it is included" | It refuses pure ML-KEM-1024 (the row says whether it takes the hybrid SecP384r1MLKEM1024 instead, which doesn't count), or it accepts it but selects another group when the client also offers others, or it is classical only | A handshake failed for another reason (a timeout, an error), so it wasn't tested |
| SSH | `mlkem1024-sha384` is the **first** method in the server's key exchange list. The SSH profile, section 5.2: both sides "MUST include mlkem1024-sha384 … and [it] MUST be the first (most preferred)" | It isn't offered (the hybrids `mlkem768x25519-sha256` and `mlkem1024nistp384-sha384` don't count; OpenSSH 10.6p1 lists only ML-KEM-768), or it is offered but not first | The server's list wasn't read |
| IKEv2 | ECP-384 with an ML-KEM-1024 additional key exchange ([RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html)). IKEv2 has no pure ML-KEM exchange, and NSA's FAQ allows a hybrid where the protocol needs one | Any other selection | |
| Inferred from a version (OpenSSL 3.5+, Go, runtimes: `(inferred)` rows) | Never. A library that can do ML-KEM-1024 doesn't show that it's configured to | Always, with the configuration fix | |
| Cloud and orchestrator policies (`ecs`, `cloud`, `mesh`) | The policy offers pure ML-KEM-1024 and no other post-quantum group: AWS's CNSA 2.0 ELB policies (`…-CNSA2-…-FIPS-PQ-2026-07`). Probe the listener to confirm the selection | Everything else: AWS `…-PQ-2025-09` (hybrids only), CloudFront, GCP, Azure, Istio, Linkerd, Consul | |
| Anything else with no group to go by | | Rows the default profile marks partly or not PQ ready | Rows PQ ready by default: pq-doctor can't tell, and says so |

There is no "partly ready" under `cnsa2`. A row is CNSA 2.0 ready or it isn't.

!!! note "What a CNSA 2.0 server may still serve to other clients"
    The TLS profile's "MUST NOT be accepted" rule applies to a server "establishing a CNSA-compliant connection", that is, with a client that offers ML-KEM-1024. A server that selects ML-KEM-1024 for those clients and gives P-384 to clients that don't offer it is ready under `cnsa2`. AWS's CNSA2 ELB policies work this way. The row says so ("clients that don't offer ML-KEM-1024 get secp384r1"), so you can see it. If you need an endpoint that refuses everything else, check `key_exchange` in the evidence: it is empty when the default handshakes were refused.

### The extra handshakes

Under `--profile cnsa2`, each TLS probe makes up to two more TLS 1.3 handshakes to the same host and port:

1. It offers **only** pure MLKEM1024. The group the server took is in the evidence as `mlkem1024_key_exchange`. If refused, the reason is in `mlkem1024_refused`, and one more handshake offering only the hybrid SecP384r1MLKEM1024 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) says how close the server is.
2. If the server took MLKEM1024, it offers MLKEM1024 first, then X25519MLKEM768, SecP384r1MLKEM1024, X25519 and secp384r1. The group the server selected is in `mlkem1024_preferred`. It must be `MLKEM1024`.

`--plan` lists the extra connections. SQL Server over TDS 7.x stops at TLS 1.2, which the profile doesn't allow, so the reason given there is that.

Passive commands (`pcap`, `logs`, `app`) make no handshakes. They judge from the group they saw.

## CI gates

Under `cnsa2`, `--strict` is the CNSA 2.0 gate: it fails every row that isn't CNSA 2.0 ready.

```sh
pq-doctor probe -f endpoints.txt --profile cnsa2 --strict             # exit 2 unless every row is CNSA 2.0 ready
pq-doctor probe -f endpoints.txt --profile cnsa2 --min-coverage 80    # exit 2 below 80% ready
```

Expect public-facing servers to fail it. Browsers and most runtimes don't offer pure ML-KEM-1024 today, so a general server keeps X25519MLKEM768. Run the gate on the endpoints that serve CNSA 2.0 clients.

## How to fix a row

`--fix`, `heal` and the HTML report give each row its own fix. Under `cnsa2` it replaces the default profile's fix. In short:

| Platform | Change | Source |
|---|---|---|
| OpenSSL 3.5+ | It supports pure MLKEM1024 but doesn't offer it by default. On the listener for CNSA 2.0 clients: `MinProtocol = TLSv1.3` and `Groups = MLKEM1024:secp384r1` | [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes/), [SSL_CTX_set1_groups_list(3)](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), [SSL_CONF_cmd(3)](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) |
| nginx (on OpenSSL 3.5+) | `ssl_protocols TLSv1.3;` and `ssl_ecdh_curve MLKEM1024:secp384r1;` | [ssl_ecdh_curve](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) |
| Apache httpd (mod_ssl, OpenSSL 3.5+) | `SSLProtocol TLSv1.3` and `SSLOpenSSLConfCmd Groups MLKEM1024:secp384r1` | [SSLOpenSSLConfCmd](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd) |
| AWS ALB/NLB | `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` or `…-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07` (pure MLKEM1024). The `…-PQ-2025-09` policies offer only hybrids | [ELB security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) |
| Go | Go 1.26 adds the hybrid SecP384r1MLKEM1024, which doesn't count. Check that your Go release offers pure MLKEM1024 before relying on it, or terminate TLS for CNSA 2.0 clients in front of it | [Go 1.26 release notes](https://go.dev/doc/go1.26) |
| OpenSSH | **Not yet available.** OpenSSH 10.6p1's `ssh -Q kex` lists 16 methods, with ML-KEM at 768 only (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`); it does not list `mlkem1024-sha384` or `mlkem1024nistp384-sha384`. Keep `mlkem768x25519-sha256`; after upgrading check `ssh -Q kex` and configure only a method your release lists | [OpenSSH release notes](https://www.openssh.org/releasenotes.html) |
| strongSwan 6.0+ (IKEv2) | `proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024` | [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) |

The groups `MLKEM1024:secp384r1` drop ML-KEM-768 for clients that don't offer ML-KEM-1024: they get P-384 only. So serve CNSA 2.0 clients from their own listener or host, and keep X25519MLKEM768 on the general one.

CloudFront, GCP and Azure load balancers, and the service meshes, don't document pure ML-KEM-1024. pq-doctor's fix for those is to ask the provider, or to terminate TLS for CNSA 2.0 clients on something that offers it.

## Signatures

CNSA 2.0 names ML-DSA-87 for signatures. Changing certificates and SSH host keys is a separate migration on the classical-tier axis (`--profile nist` shows NIST status and change dates), so `--profile cnsa2` doesn't fail rows on signatures. Under it, the table notes ML-DSA-87. The [classical public-key exposure](../concepts/what-is-pq.md#ai-disclosures-and-your-inventory) summary lists every certificate key, certificate signature, handshake signature and SSH host key the rows show, with the rows that use each.

## Output

- **JSON:** `"profile": "cnsa2"` in the envelope ([JSON output](../reference/json.md)). Rows carry the verdicts above, and TLS evidence adds `mlkem1024_key_exchange`, `mlkem1024_refused` and `mlkem1024_preferred`.
- **Table:** the title says `CNSA 2.0 profile` and the verdict line `Verdict (CNSA 2.0):`.
- **HTML:** a Profile entry in the header and "CNSA 2.0 profile" above the verdict.
- **Markdown:** a `Profile: CNSA 2.0` line.

## Sources

- NSA, *Announcing the Commercial National Security Algorithm Suite 2.0* (Cybersecurity Advisory, updated May 2025): <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- NSA, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ*: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
- NSA press release, CNSA 2.0 requirements: <https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/>
- NSA's CNSA 2.0 TLS 1.3 profile, draft-becker-cnsa2-tls-profile-07, sections 5 and 7.2 (an Independent Submission, not an IETF standard): <https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/>
- NSA's CNSA 2.0 SSH profile, draft-becker-cnsa2-ssh-profile-08, section 5.2: <https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/>
- RFC 9370, multiple key exchanges in IKEv2: <https://www.rfc-editor.org/rfc/rfc9370.html>
- RFC 10024, hybrid ECDHE-MLKEM key agreement for TLS 1.3 (SecP384r1MLKEM1024 = 0x11ED), named in `mlkem1024_refused` when a server takes only the hybrid: <https://www.rfc-editor.org/rfc/rfc10024.html>

The two NSA PDFs couldn't be fetched when this page was written (media.defense.gov refused automated requests). The algorithm names and the rules above come from NSA's draft profiles, which cite them; the drafts are revised often, so check the version you're held to. Read the PDFs for the dates that apply to you.
