# Grade live endpoint signatures

`pq-doctor signatures` grades the **authentication and signature algorithms a
live TLS or SSH endpoint actually presents**. It complements `probe`, which
grades key exchange. It is read-only: it completes the same handshakes, sends
no application data and never validates the certificate chain or host identity.

```bash
pq-doctor signatures https://api.example.com ssh://git.example.com
pq-doctor signatures ./targets.txt --sni api.internal --strict --json
pq-doctor signatures https://api.example.com --cbom
```

## What it grades

For a TLS endpoint (HTTPS, databases, STARTTLS services, LDAPS, RDP, etc.):

- the certificate's **public key** algorithm (RSA, EC, Ed25519, ML-DSA, SLH-DSA, ...)
- the **signature on the certificate** (for example `sha256WithRSAEncryption` or `ML-DSA-65`)
- the **TLS handshake signature** used in the `CertificateVerify`/`ServerKeyExchange`
  (`RSA_PSS_SHA256`, `ECDSA_NISTP384_SHA384`, `ED25519`, `ML_DSA_65`, ...)

For an SSH endpoint it grades the **host-key algorithms the server offers** in
its `KEXINIT`: classical `rsa-sha2-*`, `ssh-ed25519`, `ecdsa-sha2-*` and PQ
`ssh-mldsa*`, `slh-dsa*` or `xmss*` algorithms.

## Verdicts

| `pq` | `partial` | `not_pq` | `unknown` |
|---|---|---|---|
| TLS: certificate key and certificate signature are PQ, and the observed handshake signature is not classical. SSH: the server offers PQ host-key algorithms and no classical ones | Some of certificate key, certificate signature or handshake signature is PQ, or SSH offers PQ host keys alongside classical ones | Classical certificate key/signature and handshake signature, or SSH offers classical host keys only | The endpoint could not be reached, no certificate or signature was observed, or the algorithm is unrecognised |

- **TLS certificate expiry** is shown in the row when the certificate is expired
  or expires within 30 days, but it does not change the verdict.
- **Plaintext services** (Redis without TLS, a port with SSL turned off) are
  `not_pq`: there is no authenticated handshake signature at all.
- **QUIC** keeps its certificate and handshake signature inside the encrypted
  handshake, so `signatures` reports `unknown` for a `quic://` target. Use
  `pq-doctor probe` for its key exchange.
- **IKEv2** is reported `unknown`: pq-doctor exchanges `IKE_SA_INIT` only and
  never sends `IKE_AUTH`, so peer authentication is not observed.
- **SSH** reads the offered list; the algorithm actually selected also depends
  on the client's preference. A server offering both PQ and classical host keys
  is `partial`.

## Targets and options

Targets use the same syntax as `probe`: `host[:port]`, `https://`, `ssh://`,
`postgres://`, `mysql://`, `mssql://`, `ldap://`, `ldaps://`, `smtp://`,
`rdp://`, `redis://`, `mongodb://`, `quic://`, `ike://`, and the other
service schemes. A list file works with `-f/--file` (one target per line, `#`
comments ignored).

| Flag | Effect |
|---|---|
| `-f, --file <file>` | Read more targets from a file (repeatable) |
| `--sni <name>` | Send this server name instead of the target host |
| `--parallel <n>` | Targets probed at once (default 16, 1 to 1024) |
| `--rate <n>` | At most n new connections per second across all probes |
| `--timeout <s>` | Per-connection timeout (default 5) |
| `--strict`, `--min-coverage <pct>` | Gate: exit 2 on a classical row or low coverage, 3 when nothing was judged |
| `--cbom` | CycloneDX 1.6 CBOM with the certificates, signature schemes and algorithms |
| `--fix`, `--brief`, `--json`, `--format ...`, `--redact` | As with other report commands |

`--plan` lists every target, protocol and connection before anything is sent,
and `--airgapped` refuses targets elsewhere before any lookup. On HTTPS 443
`signatures` does **not** send the `HEAD /` appliance-fingerprint request that
`probe` may send; it only performs the handshake. `--profile cnsa2` is not
applicable: this command grades signature algorithms directly, not CNSA 2.0
key establishment.

## Evidence and CBOM

Rows carry the same evidence shape as `probe` (`protocol`, `endpoint`,
`version`, `signature`, `cert`, `ssh_host_keys`). `--cbom` turns a TLS row into
a protocol asset that references the certificate's public-key and
certificate-signature algorithms plus the handshake signature; an SSH row lists
its offered host-key algorithms. The report's `scope` is `signatures`, and its
`asset` is the endpoint when one target is given (like `probe`).

## Scope and limits

- **No trust validation.** Like `probe`, it neither validates the certificate
  chain nor checks that the hostname matches; it reports what was presented.
- **Certificate chains are not inspected beyond the leaf.** The leaf's public
  key and the signature on the leaf are graded; intermediate and root
  certificates are not.
- **No application data or credentials.** No HTTP request body, database login,
  SSH authentication or client certificate is sent.
- **No application-level keys or code signing.** For certificate files and SSH
  public keys on disk use [`pq-doctor keys`](keys.md); for application crypto
  API use in source code use [`pq-doctor code`](code.md); for key exchange use
  [`pq-doctor probe`](probing.md). HSM/keystore keys, KMS, data at rest and
  code-signing stores remain explicit limitations.
- **Attestation v2 evidence.** `pq-doctor attest` folds live signature probes
  of its `--target` endpoints (the same checks as this command) and the
  certificate/SSH public-key inventory under the audited path into
  `auth-evidence.json`, grading the `authentication-signatures` claim of
  `pq-doctor-attestation/4` (and `/3`/`/2`). Legacy `pq-doctor-attestation/1` packs
  still report that claim as `not_assessed`.
