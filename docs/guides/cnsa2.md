# CNSA 2.0 (`--profile cnsa2`)

NSA's Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) names **ML-KEM-1024** for key establishment and **ML-DSA-87** for signatures. The default pq-doctor verdict counts any ML-KEM key exchange as PQ ready, so X25519MLKEM768, today's common hybrid, passes. `--profile cnsa2` is stricter. Under it, only ML-KEM-1024 key exchange counts as PQ ready.

```sh
pq-doctor probe api.example.com --profile cnsa2
pq-doctor k8s --profile cnsa2 --min-coverage 100     # a CI gate
pq-doctor scan --profile cnsa2 --json -o cnsa2.json
```

`--profile` works on every command that judges rows: `scan`, `heal`, `probe`, `docker`, `image`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `pcap`, `app` and `logs`. The default is `--profile pq`, which gives the usual verdicts. `merge` keeps each report's verdicts, so it has no `--profile`. A fleet report's `profile` is the reports' profile when they all share one, or `mixed`.

!!! warning "Not a certification"
    pq-doctor checks one thing: whether key exchange uses ML-KEM-1024. It doesn't validate a product against CNSA 2.0 or any NSA profile. It doesn't check that the implementation is validated (FIPS 140-3 / CMVP), or the symmetric algorithms and hashes (AES-256, SHA-384/512). Signatures are listed, not judged (see [below](#signatures)). Use the report as evidence of what was negotiated, not as compliance.

## What it checks

| Row | PQ ready | Partly ready | Not PQ ready | Unknown |
|---|---|---|---|---|
| TLS probe (`probe`, `k8s`, `scan`'s local ports, ...) | The server completed a handshake when offered **only** ML-KEM-1024 groups: SecP384r1MLKEM1024 (the hybrid, offered first) or MLKEM1024 (pure) | It is post-quantum with ML-KEM-768 (X25519MLKEM768, SecP256r1MLKEM768) and refused both ML-KEM-1024 groups | Classical only | The ML-KEM-1024 handshake failed for another reason (a timeout, an error) |
| SSH | The server offers an ML-KEM-1024 method: `mlkem1024nistp384-sha384` or `mlkem1024-sha384` | It offers `mlkem768x25519-sha256` (or `sntrup761x25519-sha512`) only | Classical only | |
| Inferred from a version (OpenSSL 3.5+, Go, runtimes: `(inferred)` rows) | | ML-KEM-768 by default. The fix is to configure the groups to prefer SecP384r1MLKEM1024 | as by default | |
| Cloud and orchestrator policies (`ecs`, `cloud`, `mesh`) | The policy offers ML-KEM-1024: AWS ELB `…-PQ-2025-09` policies (they add SecP384r1MLKEM1024) and the CNSA 2.0 ones (`…-CNSA2-…-FIPS-PQ-2026-07`, pure MLKEM1024) | The provider documents ML-KEM-768 only (CloudFront, GCP, Azure, Istio, Linkerd, Consul) | as by default | |
| Anything else PQ ready by default with no group to go by | | | | pq-doctor can't tell, and says so |

Rows that aren't PQ ready under the default profile keep their verdict. One exception is a TLS server that takes **only** ML-KEM-1024, such as an AWS listener with a CNSA 2.0 policy. Under the default profile it refuses pq-doctor's ML-KEM-768 probe and shows as not PQ ready. Under `--profile cnsa2` the extra handshake shows it is PQ ready.

### The extra handshake

Under `--profile cnsa2`, each TLS probe makes one more TLS 1.3 handshake. It offers SecP384r1MLKEM1024 (codepoint 0x11ED, [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) and then MLKEM1024 (0x0202). The group the server chose is in the row's evidence as `mlkem1024_key_exchange`. If the server refused, the reason is in `mlkem1024_refused`. rustls 0.23, pq-doctor's TLS library, ships pure MLKEM1024 but not the P-384 hybrid. pq-doctor builds the hybrid from rustls's own P-384 and ML-KEM-1024 (both aws-lc-rs). It was checked against OpenSSL 3.6's `s_server -groups SecP384r1MLKEM1024`. `--plan` lists the extra connection. SQL Server over TDS 7.x stops at TLS 1.2, which has no ML-KEM, so the reason given there is that.

Passive commands (`pcap`, `logs`, `app`) make no handshakes. They judge from the group they saw.

!!! note "Hybrid or pure ML-KEM-1024"
    NSA's draft TLS profile for CNSA 2.0, [draft-becker-cnsa2-tls-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/), is an Independent Submission, not an IETF standard. It asks for pure ML-KEM-1024 (MLKEM1024) and says a CNSA server must not accept anything else. Its SSH counterpart, [draft-becker-cnsa2-ssh-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/), names `mlkem1024-sha384`. pq-doctor counts either ML-KEM-1024 form as PQ ready under `cnsa2`: the hybrid SecP384r1MLKEM1024 and `mlkem1024nistp384-sha384` ([RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html)), or the pure ones. The row says which form the server took. If you need the draft profile's pure-only reading, check `mlkem1024_key_exchange` for `MLKEM1024`.

## CI gates

`--strict` fails rows that are **not PQ ready**. Partly ready rows don't fail it, under any profile. To require CNSA 2.0 key establishment everywhere, use `--min-coverage 100`. Partly ready counts as not yet there:

```sh
pq-doctor probe -f endpoints.txt --profile cnsa2 --min-coverage 100   # exit 2 unless every row takes ML-KEM-1024
pq-doctor probe -f endpoints.txt --profile cnsa2 --strict             # exit 2 only for classical-only rows
```

## How to fix a partly ready row

`--fix`, `heal` and the HTML report give each row its own fix. In short:

| Platform | Change | Source |
|---|---|---|
| OpenSSL 3.5+ | It supports SecP384r1MLKEM1024 but doesn't offer it by default: the default key shares are X25519MLKEM768 and X25519. Set `Groups = SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1` in the `system_default` section of `openssl.cnf` | [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes/), [SSL_CTX_set1_groups_list(3)](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), [SSL_CONF_cmd(3)](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) |
| nginx (on OpenSSL 3.5+) | `ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1;` | [ssl_ecdh_curve](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) |
| Apache httpd (mod_ssl, OpenSSL 3.5+) | `SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1` | [SSLOpenSSLConfCmd](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd) |
| Go 1.26+ | SecP384r1MLKEM1024 is on by default. If `tls.Config.CurvePreferences` is set, add `tls.SecP384r1MLKEM1024`, and don't turn it off with `GODEBUG=tlssecpmlkem=0` | [Go 1.26 release notes](https://go.dev/doc/go1.26) |
| AWS ALB/NLB | Any `ELBSecurityPolicy-…-PQ-2025-09` policy adds SecP384r1MLKEM1024. `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` and `…-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07` offer pure MLKEM1024 | [ELB security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) |
| OpenSSH | **Not yet available.** OpenSSH's release notes through 10.x list `mlkem768x25519-sha256` (the default since 10.0) and no ML-KEM-1024 method. Keep `mlkem768x25519-sha256` until one ships, then put it first in `KexAlgorithms` | [OpenSSH release notes](https://www.openssh.org/releasenotes.html), [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html) |

CloudFront, GCP and Azure load balancers, and the service meshes, document ML-KEM-768 only. pq-doctor's fix for those is to ask the provider.

## Signatures

CNSA 2.0 names ML-DSA-87 for signatures. Certificates and SSH host keys are classical almost everywhere today, and changing them is a separate migration. So `--profile cnsa2` doesn't fail rows on signatures. Under it, the table notes ML-DSA-87. The [classical public-key exposure](../concepts/what-is-pq.md#ai-disclosures-and-your-inventory) summary lists every certificate key, certificate signature, handshake signature and SSH host key the rows show, with the rows that use each.

## Output

- **JSON:** `"profile": "cnsa2"` in the envelope ([JSON output](../reference/json.md)). Rows carry the verdicts above, and TLS evidence adds `mlkem1024_key_exchange` / `mlkem1024_refused`.
- **Table:** the title says `CNSA 2.0 profile` and the verdict line `Verdict (CNSA 2.0):`.
- **HTML:** a Profile entry in the header and "CNSA 2.0 profile" above the verdict.
- **Markdown:** a `Profile: CNSA 2.0` line.

## Sources

- NSA, *Announcing the Commercial National Security Algorithm Suite 2.0* (Cybersecurity Advisory, updated May 2025): <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- NSA, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ*: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
- NSA press release, CNSA 2.0 requirements: <https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/>
- RFC 10024, hybrid ECDHE-MLKEM key agreement for TLS 1.3 (SecP384r1MLKEM1024 = 0x11ED): <https://www.rfc-editor.org/rfc/rfc10024.html>
- RFC 10042, ML-KEM hybrid key exchange for SSH (`mlkem1024nistp384-sha384`): <https://www.rfc-editor.org/rfc/rfc10042.html>
- NSA's draft CNSA 2.0 profiles for TLS 1.3 and SSH (Independent Submissions): <https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/>, <https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/>

The two NSA PDFs couldn't be fetched when this page was written (media.defense.gov refused automated requests). The algorithm names above match NSA's draft TLS profile, which cites them. Read the PDFs for the dates that apply to you.
