# Findings glossary

Every row pq-doctor prints has a **check**. It's the `check` field in [`--json`](json.md), and `pq-doctor heal` links each fix to its entry here. This page explains what each check looks at, what its verdicts mean, and what usually fixes it. For the exact steps on your OS, run `pq-doctor heal`.

## Words you'll see in many rows

The first five are the statuses. The table, the HTML report and the Markdown export show the label; `--json`, the CSV export and SARIF keep the value in brackets, so scripts and `jq` filters should use those (`select(.status == "not_pq")`), not the table text. "Ready" is about the thing in the row as it's set up today: a server or client that negotiates or offers hybrid ML-KEM key exchange, or a library that offers it by default.

| In the row | What it means |
|---|---|
| **PQ ready** (`pq`) | The key exchange uses a hybrid ML-KEM group (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH), or this version offers one by default. Recorded traffic stays safe. |
| **partly ready** (`partial`) | Part of the way there: an ML-KEM group is enabled but not first, some versions are PQ and others aren't, or the data path is classical while the control path is PQ. |
| **not PQ ready** (`not_pq`) | Classical key exchange only, or no encryption at all. Traffic recorded today can be decrypted once a large quantum computer exists. |
| **unknown** (`unknown`) | pq-doctor couldn't get a verdict: it couldn't connect, couldn't read a config, or the library doesn't say. The detail says why. |
| **info** (`info`) | A note, not a verdict: something PQ doesn't apply to yet (SSH keys), or something another command checks (`pq-doctor docker`). It isn't in the fix plan and never fails `--strict`. |
| `negotiated X25519MLKEM768` | A real handshake used that group. This is the strongest evidence pq-doctor has. |
| `negotiated X25519, classical` | A real handshake used a classical group, either because one side has no ML-KEM or because a setting pins classical groups. |
| `(tested)` | pq-doctor asked the library to use ML-KEM and checked whether it worked, instead of going by the version number. |
| `(inferred)` | Judged from a version number or a build record, not a handshake. It's usually right, but check it with a probe if it matters. |
| `auth RSA_PSS_SHA256 (classical)` | The certificate's signature. The NIST classical tier and change date are shown with `--profile nist`; the key-exchange verdict does not turn red on authentication alone. |
| `host key ... (classical)` | The same for SSH host keys; OpenSSH 10.6+ supports `ssh-mldsa44-ed25519`, and `--profile nist` reports each offered key type's tier and change date. |
| For `keys` and `signatures` | The same status words grade **signature/auth readiness** directly: `pq` means the certificate/SSH key or live certificate + handshake signature is post-quantum, `partial` means some part is, `not_pq` means classical only, and `unknown` means it could not be judged. See [TLS signature](#tls-signature), [SSH host key](#ssh-host-key), [certificate file](#x509-cert), [certificate revocation list](#x509-crl), [SSH public key file](#ssh-key), [SSH certificate](#ssh-cert), [PEM public key](#pem-key), [JSON Web Key](#jwk-key), [private-key header](#private-key), [JKS private-key entry](#keystore-private-key) and [keystore metadata](#keystore). |
| `server sent handshake_failure to a hello offering only PQ groups` | The server answered with a TLS `handshake_failure` alert to pq-doctor's PQ-only ClientHello; the row also shows the group a typical client completes with. |
| `connection closed before any TLS reply` / `connection reset before any TLS reply` | The peer closed or reset the connection before any TLS bytes; on its own that is unknown. When the classical hello completes, the row says `classical hello completes (X25519); PQ-only hello: connection closed before any TLS reply`, which is not PQ ready because the classical path has a verdict. |
| `server sent illegal_parameter` | The peer sent a TLS `illegal_parameter` alert; the row is unknown, not a refusal. |
| `no reply within N s (timeout)` | No TLS reply arrived before the `--timeout`; the row is unknown and the gate reason is `timed out after N s`. |
| `the port answered, but not with TLS (first bytes: '...')` | The port answered with non-TLS bytes (at most 16 printable bytes shown); the row is unknown and the gate reason is `not a TLS service`. |
| `classical only: secp256r1` | The server answered, but only with the classical groups listed. |
| `connecting to ...` / `timed out` | No verdict: the port is closed, filtered or unreachable from where pq-doctor ran. |

## Libraries and system settings

### System OpenSSL {#system-openssl}

The TLS library most things on the host link against (nginx, curl, PHP, Postfix, Ruby, Python). pq-doctor runs `openssl version` and then **tests** it: it asks the library to use `X25519MLKEM768` and checks whether it refuses. It also reads the config the binary would load (`OPENSSL_CONF`, or its `OPENSSLDIR`/`openssl.cnf`, or one next to the library) and its includes, with `OPENSSL_CONF_INCLUDE` as their path prefix. A relative `.include` is resolved against the process's working directory, as OpenSSL does. A config that names its defaults indirectly (`openssl_conf` → `ssl_conf` → `system_default`) is followed. A service that links a library but has no config pq-doctor can find is **unknown**, not PQ by default, and so is a service whose environment pq-doctor cannot read (always on macOS and Windows, or another user's process on Linux), because it could set `OPENSSL_CONF`.

- **PQ ready**: OpenSSL 3.5+ supports ML-KEM and offers it by default, and `[system_default_sect]` doesn't remove it.
- **partly ready**: it supports ML-KEM, but the defaults don't offer it.
- **not PQ ready**: the library refuses the group, or a `Groups` line leaves out `X25519MLKEM768`, or `MaxProtocol` is below TLS 1.3. Typical causes are OpenSSL 3.0-3.4, OpenSSL 1.1.1, macOS's LibreSSL, or an `openssl.cnf` override.
- **unknown**: the version or the config could not be read; pq-doctor won't guess.
- **Fix**: move to a distro release with OpenSSL 3.5+ (Debian 13, Ubuntu 26.04, RHEL/Rocky 10, Fedora 42+, Alpine 3.22+), and remove `Groups`/`MaxProtocol` overrides from `openssl.cnf` or `OPENSSL_CONF`. On macOS, use Homebrew's `openssl@3` and Homebrew builds of the tools that matter.

### Homebrew OpenSSL {#homebrew-openssl}

macOS only. It's the `openssl@3` that Homebrew installed, which Homebrew's curl, PHP, Python and Ruby builds use. It's tested the same way as the system OpenSSL. **Fix**: `brew upgrade openssl@3`.

### System crypto policy {#crypto-policy}

RHEL, Rocky, Alma, CentOS Stream, Oracle Linux, Fedora, Amazon Linux 2023 and SLES/openSUSE Leap 16. The system-wide crypto policy decides which groups OpenSSL, GnuTLS and NSS may offer, whatever their version.

- **not PQ ready / partly ready**: the policy's `Groups` doesn't include ML-KEM. EL9 and Amazon Linux 2023 ship OpenSSL 3.5, but their `DEFAULT` policy leaves ML-KEM out, for sshd's key exchange too.
- **Fix**: `sudo update-crypto-policies --set DEFAULT:PQ` (the command is in `crypto-policies-scripts` on minimal installs), then restart services. That one command also fixes the HTTPS, nginx and SSH server rows. EL10's and SUSE 16's `DEFAULT` already include ML-KEM.

## Servers on this host

### HTTPS on this box {#https-local}

A real TLS handshake to `127.0.0.1:443` (or `--https-port`). pq-doctor offers only PQ groups, then a normal mix, and reports what the server picked. The row also shows the certificate's key and warns when it expires soon. **Fix**: usually the system OpenSSL, then the web server's group setting (see [nginx](#nginx)).

### nginx config {#nginx}

pq-doctor reads the nginx configuration (`nginx -T`, or the files under `--config-root`) for `ssl_ecdh_curve` and `ssl_protocols`.

- **not PQ ready**: `ssl_ecdh_curve` pins classical groups (for example `prime256v1`), or TLS is limited below 1.3.
- **Fix**: put `X25519MLKEM768` first in `ssl_ecdh_curve`, or remove the line to use OpenSSL's defaults, then `nginx -t && nginx -s reload`.

### Apache httpd {#apache}

pq-doctor reads the Apache configuration (Debian `/etc/apache2/apache2.conf`, RHEL `/etc/httpd/conf/httpd.conf`, Homebrew `$(brew --prefix)/etc/httpd/httpd.conf`, or the same paths under `--config-root`) and follows its `Include` and `IncludeOptional` lines, so only enabled sites and modules count. It looks for `SSLEngine on`, `SSLOpenSSLConfCmd Curves` / `Groups` and `SSLProtocol`. mod_ssl uses the system OpenSSL (Homebrew's httpd uses Homebrew's), so with no override the verdict follows that library and, on RHEL, the crypto policy.

There's no row when Apache serves no TLS at all (no `SSLEngine on`), as on macOS out of the box.

- **PQ ready**: TLS is on, TLS 1.3 is allowed, no group list leaves ML-KEM out, and the library is OpenSSL 3.5+.
- **not PQ ready**: `SSLOpenSSLConfCmd Curves` or `Groups` pins classical groups (for example `prime256v1`), `SSLProtocol` (or `SSLOpenSSLConfCmd MaxProtocol`) leaves out TLSv1.3, or the library has no ML-KEM.
- **Fix**: put `SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1:secp384r1` in the TLS virtual host (or remove the line), allow TLS 1.3 with `SSLProtocol -all +TLSv1.2 +TLSv1.3`, then `apache2ctl configtest && systemctl reload apache2` (RHEL: `httpd`). Without root, included files may be unreadable and the row says so.

### TLS endpoint {#tls}

The generic row for a TLS port that pq-doctor probed: from `pq-doctor probe`, a well-known port on the host, or a Kubernetes or Docker service. It's the same handshake as [HTTPS on this box](#https-local). On HTTPS 443 it follows the mixed handshake with one `HEAD /` and can add "likely &lt;appliance&gt;" from a default certificate or a `BIGipServer`/`NSC_` cookie; the fix then says the network team or the vendor owns the firmware upgrade. **Fix**: upgrade the TLS library of whatever terminates TLS there (web server, load balancer, CDN, proxy), and remove any pinned group list.

### QUIC / HTTP/3 endpoint {#quic}

`probe quic://host[:port]` sends QUIC v1 (falling back to v2 after a Version Negotiation) Initial packets containing a TLS 1.3 ClientHello, offers PQ-only groups first and then the usual PQ-first mix, decrypts the server's Initial ServerHello with the published Initial keys, and reports the selected key-exchange group. The certificate and TLS authentication signature are encrypted in the handshake, so the row shows the group, protocol and PQ verdict; the certificate is listed as hidden. **PQ ready** when the PQ-only offer selected an ML-KEM group, **partly ready** when it accepts ML-KEM but picks a classical group when both are offered, and **not PQ ready** when only a classical group is selected. Unreachable endpoints, timeouts and servers that never answer with a ServerHello are **unknown**, never a false PQ verdict. **Fix**: the same TLS stack and group settings as [TLS endpoint](#tls); for CDN/HTTP/3 providers ask for their PQ TLS timeline. Evidence goes into the CBOM as a TLS protocol asset.

### TLS signature {#tls-signature}

Rows from `pq-doctor signatures` for a TLS endpoint: it completes the same read-only handshake as `probe` (no `HEAD /` request, no application data) and grades the leaf certificate public key, the signature on the leaf certificate, the TLS handshake signature and every presented certificate-chain certificate's key/signature algorithms. It checks the presented chain's issuer/subject links, signatures, validity periods, CA constraints and hostname; it does not validate against a trust anchor or revocation list. It also records whether the server sent a TLS `CertificateRequest` (mutual TLS) and the signature schemes it accepts for client certificates (`client_auth_requested`, `client_auth_signatures`); no client certificate is sent. A presented chain with a non-PQ certificate or a client-certificate request accepting classical signature schemes downgrades an otherwise PQ row to `partial`; chain issues and client-auth notes are reported in the detail and evidence (`chain`, `chain_valid`, `chain_issues`, `hostname_matches`).

- **PQ ready**: certificate public key and certificate signature are ML-DSA/SLH-DSA and the observed handshake signature is not classical.
- **partly ready**: one of the certificate key, certificate signature or handshake signature is post-quantum (for example a PQ leaf key signed by a classical CA).
- **not PQ ready**: classical certificate and handshake signature (RSA, ECDSA, Ed25519, ...), or plaintext/SSL off.
- **unknown**: unreachable, no certificate or signature observed, an unrecognised algorithm, or QUIC (its certificate is hidden in the encrypted handshake).
- **Fix**: issue certificates with ML-DSA/SLH-DSA keys, have the CA sign with a PQ signature algorithm, and enable PQ signature schemes in the TLS stack; keep classical certificates for clients that cannot verify PQ signatures during migration. For key exchange use [TLS endpoint](#tls) / `probe`.

### SSH host key {#ssh-host-key}

Rows from `pq-doctor signatures` for an SSH endpoint: it reads the server's `KEXINIT` (no authentication) and grades the host-key algorithms it offers.

- **PQ ready**: offers PQ host-key algorithms (`ssh-mldsa*`, `slh-dsa*`, `xmss*`) and no classical ones.
- **partly ready**: offers PQ host keys alongside classical ones; the client's preference decides which is used.
- **not PQ ready**: offers classical host keys only (`rsa-sha2-*`, `ssh-ed25519`, `ecdsa-sha2-*`, ...).
- **unknown**: unreachable or no recognised host-key algorithm.
- **Fix**: migrate sshd host keys to a PQ host-key algorithm supported by the server and all clients; keep a classical host key during migration only where old clients need it. For key exchange use [SSH endpoint](#ssh).

### Certificate file {#x509-cert}

Rows from `pq-doctor keys` for a PEM/DER certificate file (including OpenSSL `TRUSTED CERTIFICATE` PEM blocks, and certs inside JKS or extracted from PKCS#7/CMS bundles; PKCS#7/CMS signatures and content are not verified). Grades the certificate public key and the certificate signature algorithm; `partial` when only one is post-quantum; `unknown` when the algorithm OID is unrecognised. Evidence includes the parsed key, signature algorithm, Extended Key Usage (`eku`), Subject Alternative Names (`sans`), Key Usage (`key_usage`), Basic Constraints (`is_ca`, `path_len`), Subject/Authority Key Identifier (`ski`, `aki`), Certificate Policies (`policies`), CRL Distribution Points (`crl_urls`), OCSP/AIA URLs (`ocsp_urls`, `ca_issuer_urls`; reported, not fetched or queried), issuer, expiry and SHA-256 fingerprint; the certificate feeds `--cbom`. Certificates carrying the EKU `codeSigning` are labelled `code-signing EKU codeSigning` in the detail (other EKU purposes are listed as `EKU ...`), and the detail notes expired, not-yet-valid and expiry-within-30-days dates (informational; it does not change the algorithm verdict). A linked multi-certificate PEM bundle attaches chain validation evidence (`chain`, `chain_valid`, `chain_issues`; issuer links, signatures, expiry, CA constraints; no trust-anchor lookup) and a chain note to the leaf row. **Fix**: reissue with ML-DSA/SLH-DSA keys and CA signatures, and check the live endpoint with `pq-doctor signatures` (or the signing artifact/tool for a code-signing certificate).

### Certificate revocation list {#x509-crl}

Rows from `pq-doctor keys` for PEM (`BEGIN X509 CRL`) or DER X.509 CRLs. Grades the **CRL signature algorithm** as `pq` (ML-DSA/SLH-DSA), `not_pq` (RSA/ECDSA/Ed25519/...) or `unknown`. Evidence includes the CRL issuer, signature algorithm, revoked certificate count, CRL number when present, this/next update timestamps and SHA-256 fingerprint (`crl`), and the detail notes expired or near-expiry next-update dates. The CRL signature, issuer trust and revocation status are **not verified** and nothing is fetched.

### SSH public key file {#ssh-key}

Rows from `pq-doctor keys` for SSH public-key lines (`known_hosts`, `authorized_keys`, `*.pub`). Grades the key type: PQ for `ssh-mldsa*`, `slh-dsa*` and similar; classical for `ssh-rsa`, `ssh-ed25519`, `ecdsa-*` and `sk-*`. Private-key files may be opened to detect PEM headers, but private-key bodies are never decoded, decrypted or printed.

### SSH certificate {#ssh-cert}

Rows from `pq-doctor keys` for OpenSSH certificate public keys (`*-cert-v01@openssh.com`). The certificate blob is parsed for the leaf public-key type, user/host type, key id, validity, principal count and the signing CA public-key algorithm: leaf and CA both PQ (`ssh-mldsa*`, `slh-dsa*`) is `pq`; one of them PQ is `partial`; both classical (`ssh-rsa`, `ssh-ed25519`, `ecdsa-*`, `sk-*`) is `not_pq`; an unrecognised key type is `unknown`. Evidence lists the leaf and CA key types under `ssh_host_keys` and feeds the CBOM. Ed25519, RSA (`rsa-sha2-256`/`rsa-sha2-512`/`ssh-rsa`) and ECDSA (nistp256/384/521) CA signatures are verified and reported in the detail (`CA signature verified` / `does not verify` / `not verified (algorithm unsupported)`), with expired/not-yet-valid dates noted; trust in the CA and certificate use (host/user) are not verified. **Fix**: migrate host/user keys and the issuing SSH CA to ML-DSA/ML-KEM where supported, and re-sign certificates.

### PEM public key {#pem-key}

Rows from `pq-doctor keys` for PEM or DER public keys (`BEGIN PUBLIC KEY` SubjectPublicKeyInfo, `BEGIN RSA PUBLIC KEY` PKCS#1, or a single DER SPKI/PKCS#1 key). Grades the key algorithm: **PQ ready** for ML-DSA/ML-KEM/SLH-DSA public keys; **not PQ ready** for RSA, EC, Ed25519/Ed448 and other classical keys; **unknown** for an unrecognised algorithm OID. Evidence carries `protocol: pem` and `public_key` (`key_algorithm`, `key_size`, `curve`, `pq`) and feeds the CBOM/exposure; no private material is read or printed and key usage/trust is not verified. **Fix**: replace as a signing/authentication key with an ML-DSA/SLH-DSA key, or as a key-establishment key with ML-KEM where supported, and rotate the corresponding private key.

### JSON Web Key {#jwk-key}

Rows from `pq-doctor keys` for JSON Web Keys found in `*.json`, `*.jwks` or `*.jwk` files (a `keys` array or a single JWK object). Public metadata only: `kid`, `kty`, `alg`, `crv`, `use` and `key_ops`; key material (`n`, `e`, `x`, `y`, `k`, `d`, ...) is never read into the report or printed. **PQ ready**: AKP keys with `ML-DSA*`/`ML-KEM*`/`SLH-DSA` algorithms. **not PQ ready**: RSA, EC, OKP (Ed25519/Ed448/X25519/X448) and DSA keys. **info**: symmetric `oct` keys (HMAC/encryption; key length/use not graded). **unknown**: unrecognized `kty`/algorithm. Evidence is `protocol: jwk` with `jwk` metadata and feeds the CBOM/exposure; JWK trust and intended use are not verified. **Fix**: migrate asymmetric signing/encryption JWKs to ML-DSA/ML-KEM where supported, rotate keys, and keep private JWK material out of files and reports.

### Private-key header {#private-key}

`info` rows from `pq-doctor keys` when a PEM or OpenSSH private-key header is present (`ENCRYPTED PRIVATE KEY`, `PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `DSA PRIVATE KEY`, `OPENSSH PRIVATE KEY`). Detection is by header only: the body is never decoded, decrypted, parsed or printed. Encrypted keys are reported as metadata; unencrypted private-key blocks are flagged for encrypted storage/HSM/KMS and rotation if exposed. This is not a key-algorithm grade.

### Keystore metadata {#keystore}

`info` rows from `pq-doctor keys` for keystore/truststore files. JKS files (magic `0xFEEDFEED`) are parsed without a password for trusted certificate entries and private-key entry certificate chains; the summary row reports entry counts and parsed certificate count. PKCS#12 (`.p12`/`.pfx`), JCEKS, BCFKS and unparsed Java `.keystore`/`.truststore` files are recognized by magic/extension and reported metadata-only (`info`). Encrypted key material and keystore contents are never decrypted or printed.

### JKS private-key entry {#keystore-private-key}

Rows from `pq-doctor keys` for a private-key entry in a JKS keystore, graded from the public-key algorithm of its certificate chain's leaf certificate: `pq` for ML-DSA/SLH-DSA, `not_pq` for classical RSA/ECDSA/Ed25519 keys, `unknown` when the certificate algorithm is unknown, `info` when no parsable chain is present. A PQ leaf with a non-PQ chain (RSA/ECDSA-signed certificate or classical intermediate) is `partial`. Multi-certificate chains carry chain validation evidence (`chain`, `chain_valid`, `chain_issues`) and a chain note. The encrypted private-key bytes are skipped and **never decrypted or printed**. **Fix**: re-key with ML-DSA/SLH-DSA in the keystore and migrate trust/verification to the new certificates.

### Ingress {#ingress}

Kubernetes mode: the TLS entry point of an Ingress (or Gateway) host. Whether it's PQ depends on the controller's TLS library and settings: ingress-nginx's `ssl-ecdh-curve`, Envoy's `ecdh_curves`, Traefik's `curvePreferences`. **Fix**: upgrade the controller and set its curve list with `X25519MLKEM768` first.

### SSH server {#ssh-server}

pq-doctor reads the server's `KEXINIT` on port 22 (or `--ssh-port`) and lists the key-exchange methods it offers.

- **PQ ready**: it offers a PQ method: `mlkem768x25519-sha256` (OpenSSH 9.9+, default from 10.0), `sntrup761x25519-sha512`, or the NIST-curve ML-KEM hybrids.
- **not PQ ready**: only classical methods. Typical causes are OpenSSH 8.8 or older, or a `KexAlgorithms` line that leaves PQ out.
- **Fix**: upgrade OpenSSH, or put `mlkem768x25519-sha256` first in `KexAlgorithms` and reload `sshd`.

### SSH endpoint {#ssh}

The same check for an SSH target from `pq-doctor probe` or `--domain`.

### SSH client (outbound) {#ssh-client}

What this host's `ssh` offers when it connects out, read from `ssh -Q kex` and `ssh -G`. **Fix**: upgrade OpenSSH, or remove a `KexAlgorithms` override from `~/.ssh/config` or `/etc/ssh/ssh_config`.

### PostgreSQL {#postgres}

A real handshake using PostgreSQL's `SSLRequest`, on `localhost:5432` or a `postgres://` target. A server with `ssl = off` is **not PQ ready**: its connections are plaintext. PostgreSQL uses the system OpenSSL, but before version 18 `ssl_ecdh_curve` takes a single classical curve, so it can't use PQ groups even on OpenSSL 3.5 (some distros backport multi-group support). **Fix**: PostgreSQL 18+ on OpenSSL 3.5+, with `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` (the default doesn't include it), then reload. Clients (libpq, psycopg, PHP's pdo_pgsql, node-postgres) need OpenSSL 3.5+ too.

### LDAP and LDAPS {#ldap}

`ldap://host:389` (or a bare port 389, or a Kubernetes port named `ldap`) sends the LDAP StartTLS ExtendedRequest and then does the TLS handshakes; `ldaps://host:636` (or port 636 / named `ldaps`) starts TLS directly. It never binds, searches or sends credentials. The row reports TLS version, the selected group, the certificate and the PQ verdict like [TLS endpoint](#tls). A server that answers StartTLS with an error is **unknown** with the LDAP result code, and an unreachable server is **unknown**, not "not PQ ready". **Fix**: enable LDAPS or StartTLS on a TLS library that offers ML-KEM (OpenSSL 3.5+ or a current TLS library) and allow TLS 1.3; Active Directory uses Windows Schannel, so see [Windows Schannel](#schannel).

### MySQL / MariaDB {#mysql}

A real handshake on `localhost:3306` or a `mysql://` target: pq-doctor reads the server's greeting, sends an `SSLRequest` (no user name, no password; it never logs in), then does the TLS handshakes. The row shows the server version from the greeting. A server that doesn't offer TLS is **not PQ ready**: its connections are plaintext. MySQL 8.4 picks a classical group even on OpenSSL 3.5 and has no setting to change it. **Fix**: MariaDB linked against OpenSSL 3.5+, which negotiates `X25519MLKEM768` by itself; or MySQL 26.7+ built with OpenSSL 3.5+, which prefers PQ groups by default (`tls_kex` lists them, `force_pqc = ON` refuses classical sessions). If TLS is off, turn it on (`ssl_cert`, `ssl_key`, `require_secure_transport = ON`). Clients need OpenSSL 3.5+ too. **Unknown** with a message like "Host ... is not allowed to connect" means the server refused pq-doctor's address before TLS started.

### SQL Server {#mssql}

A real handshake on `localhost:1433` or an `mssql://` / `sqlserver://` target. pq-doctor first tries TDS 8.0 strict encryption (TLS straight away, ALPN `tds/8.0`, SQL Server 2022+). If the server closes that connection, it falls back to TDS 7.x: a `PRELOGIN` asking for encryption, then the TLS handshake carried inside `PRELOGIN` packets. It never logs in and sends no credentials. The row shows the server version from the `PRELOGIN` response and which path worked. TDS 7.x encryption stops at TLS 1.2, which has no PQ groups, so **only strict encryption can be PQ**. A server that answers `ENCRYPT_NOT_SUP` is **not PQ ready** (plaintext). The strict attempt shows up in the SQL Server error log as error 17821 ("A valid TLS certificate is not configured to accept strict ... connections") on servers that aren't set up for it. **Fix**: SQL Server 2022+ with a certificate that strict encryption accepts, clients connecting with `Encrypt=Strict`, and a TLS library that offers ML-KEM with TLS 1.3: Schannel with the ML-KEM update on Windows ([Windows Schannel](#schannel)), OpenSSL 3.5+ on Linux. SQL Server 2022 on Linux rejects TLS 1.3 in `mssql-conf set network.tlsprotocols` (tested with 2022 CU27 on OpenSSL 3.0.2); Microsoft documents TLS 1.3 on by default from SQL Server 2025.

### Oracle TCPS {#oracle}

A TLS handshake on `localhost:2484` or an `oracle://` / `tcps://` target (port 2484, the TCPS port in Oracle's examples). Oracle's native network encryption on 1521 is **not TLS**: it uses classical Diffie-Hellman key negotiation, and pq-doctor doesn't check it. A port without TLS is reported as plain Oracle Net, **not PQ ready**. **Fix**: add a TCPS endpoint to the listener with a wallet and point clients at it; check Oracle's documentation for your release for ML-KEM in TLS.

### CockroachDB {#cockroachdb}

Port 26257 or a `cockroach://` target: CockroachDB speaks the PostgreSQL protocol, so pq-doctor sends a PostgreSQL `SSLRequest`, then does the TLS handshakes. A node started with `--insecure` is **not PQ ready** (plaintext). CockroachDB is Go and doesn't set a curve list, so releases built with Go 1.24+ negotiate `X25519MLKEM768` (tested: v26.4.2, Go 1.26). **Fix**: certificates instead of `--insecure`; a release built with Go 1.24+ (`cockroach version` shows the Go version).

### YugabyteDB {#yugabytedb}

A `yugabyte://` target (port 5433), or a Kubernetes port named `ysql`/`yugabyte`: YSQL speaks the PostgreSQL protocol, so pq-doctor sends an `SSLRequest`. A bare `host:5433` is probed the same way but labelled `postgres`, because 5433 is also a second PostgreSQL cluster on Debian/Ubuntu and Vertica's port. YSQL is a PostgreSQL fork on OpenSSL. **Fix**: turn on client-to-server encryption if it's off; for PQ, check which PostgreSQL version your release is based on (before 18, `ssl_ecdh_curve` takes one classical curve) and its OpenSSL version.

### NATS {#nats}

Port 4222 or a `nats://` target. The server speaks first with an `INFO {...}` line: pq-doctor reads it (the row shows the server version), and if it offers TLS (`tls_required` or `tls_available`), starts the TLS handshake. A server in `handshake_first` mode says nothing and waits for TLS: after 1.5 s of silence pq-doctor starts TLS. A server that doesn't offer TLS is **not PQ ready** (plaintext). nats-server sets its own curve list: up to 2.11 it's X25519, P-256, P-384, P-521, so it's classical even on Go 1.24+ (tested: 2.10.29); from 2.12 it starts with `X25519MLKEM768` (tested: 2.15.3). **Fix**: nats-server 2.12+, and no `curve_preferences` that leaves the hybrid out.

### Redis {#redis}

A TLS handshake on the Redis TLS port, when one is configured. A Redis port without TLS is reported as not PQ ready, because the traffic isn't encrypted at all (fine only if it never leaves the box). **Fix**: enable `tls-port` with a Redis built against OpenSSL 3.5+, or put a PQ TLS proxy in front of it.

### Service that may use TLS {#maybe-tls}

Ports where TLS is optional or only a convention. The row says whether the port spoke TLS and, if so, which group it used. A port that answers with a TLS alert speaks TLS but refused pq-doctor's handshake (often a required client certificate): that's **unknown**, not plaintext. **Fix**: enable TLS, and make sure the service's TLS library is new enough. What decides it, per service:

| Service | Port, scheme | What decides PQ |
|---|---|---|
| MongoDB | 27017, `mongodb://` | The OpenSSL `mongod` links (3.5+) |
| Elasticsearch / OpenSearch | 9200, `elasticsearch://` | The bundled JDK: 27+ |
| Kibana, Grafana, OTLP | 5601, `grafana` name, 4317/4318 | Node 22.20+; Go 1.24+ |
| Kafka | 9093, `kafka://` | Brokers: JSSE, so JDK 25.0.5+ or 27+. librdkafka clients: OpenSSL 3.5+ |
| RabbitMQ | 5671, `amqps://` | Erlang/OTP `ssl`: 28.3+ supports the hybrid, 29+ prefers it by default (tested: RabbitMQ 4.4.1 on OTP 29, PQ) |
| MQTT | 8883, `mqtts://` | Mosquitto: OpenSSL 3.5+. EMQX: Erlang/OTP |
| etcd | 2379/2380, `etcd://` | Go 1.24+ builds (tested: v3.6.0 built with Go 1.23, classical) |
| Consul | 8501/8503, `consul://` | Go 1.24+ builds; no explicit curve list |
| Vault | `vault://` (8200, shared with Elastic APM Server) | Vault 1.19.4+/1.20+ uses the hybrid for TLS 1.3 (tested: 2.2.2, PQ) |
| Cassandra / ScyllaDB | 9142, `cassandra://` | Cassandra: JDK 25.0.5+ or 27+. Port 9142 is deprecated in Cassandra 5.0 and removed in 6.0 (TLS shares 9042 there) |
| ClickHouse | 9440, `clickhouse://` (HTTPS 8443 is shared: use a port name) | Sets one ECDH curve, prime256v1 by default, so classical even on OpenSSL 3.5 (from source) |
| Neo4j | 7687, `neo4j://`, `bolt://` | JSSE by default: JDK 25.0.5+ or 27+ |
| CouchDB | 6984, `couchdb://` | Erlang/OTP `ssl` |
| Memcached | 11211, `memcached://` | OpenSSL 3.5+ (TLS is a build option, same port as plaintext) |
| Qdrant | 6333/6334, `qdrant://` | rustls with the ring provider: no ML-KEM (tested: classical). Use a PQ proxy |
| Weaviate | `weaviate://` (8080 and 50051 are shared) | gRPC TLS: Go 1.24+. Built-in REST TLS pins P-256 (from source) |
| Milvus | 19530, `milvus://` | Go 1.24+ builds |
| Chroma | `chroma://` (8000 is shared) | No built-in TLS: use a PQ proxy |
| Meilisearch | 7700, `meilisearch://` | rustls with the ring provider: no ML-KEM. Use a PQ proxy |
| Typesense | 8108, `typesense://` | Bundled OpenSSL 3.0: no ML-KEM. Use a PQ proxy |

### SMTP STARTTLS {#smtp}

`EHLO`, then `STARTTLS`, then a handshake on port 25, 587 or 465. Postfix and Exim use the system OpenSSL. **Fix**: system OpenSSL 3.5+, and in Postfix remove any `tls_eecdh_*` or `smtpd_tls_eecdh_grade` pin.

### RDP {#rdp}

Remote Desktop on port 3389. pq-doctor completes RDP's negotiation, then the TLS handshake. RDP uses Windows Schannel, so it's PQ only when [Schannel](#schannel) is. **Fix**: see Schannel.

### Windows Schannel {#schannel}

Windows' own TLS, used by IIS, RDP, .NET, PowerShell and `curl.exe`. pq-doctor reads the build number, `Get-TlsEccCurve`, and the Group Policy curve list.

- **not PQ ready, "needs an update"**: this build has no ML-KEM. It arrived in Windows 11 24H2/25H2 build 26100.8514 and in Windows Server 2025 (KB5099536).
- **not PQ ready, "disabled (Windows' default)"**: the support is there, but `X25519_MLKEM768` is off. Turn it on with `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0`.
- **"set by Group Policy"**: a policy value under `HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002` (`EccCurves`) overrides `Enable-TlsEccCurve`. Change the policy (the *ECC Curve Order* setting) instead.
- **partly ready**: ML-KEM is enabled but not first.
- The **IIS** and **PowerShell outbound (Schannel)** rows share this check. The PowerShell row is a real request.

## Outbound traffic

### Outbound requests {#outbound}

Rows like `curl outbound`, `HTTPie outbound`, `wget outbound`, `PHP outbound`, `Node.js outbound`, `npm outbound`, `Yarn outbound`, `pnpm outbound`, `Bun outbound`, `Deno outbound`, `Python outbound` and `Ruby outbound`, plus the tools that download for you: `Homebrew (brew)` (its own curl for bottles, its portable Ruby for the API; `-v` shows both), `git over HTTPS` (the libcurl `git-remote-https` links, tested through the curl that uses the same library; Apple's git uses macOS's LibreSSL curl), and `nvm downloads` (the first curl on PATH). Each one makes a single real HTTPS request to `https://pq.cloudflareresearch.com/cdn-cgi/trace` with that runtime's own TLS stack, and reads back the group that was used (`kex=`). These requests happen only with `--online`; by default the rows are inferred from the library version. `npm outbound`, `Yarn outbound` and `pnpm outbound` use the Node.js runtime they run on; `Bun outbound` (BoringSSL) and `Deno outbound` (Rust TLS) are unknown offline until `--online` tests them.

- **not PQ ready**: the runtime's TLS library has no ML-KEM. Node.js bundles its own OpenSSL (22.20+ and 24.x have 3.5). Python and Ruby use the OpenSSL they were built against. macOS's own curl, Python and Ruby use LibreSSL.
- **Fix**: upgrade the runtime, or rebuild it against OpenSSL 3.5+. Watch for code that pins curves (`CURLOPT_SSL_EC_CURVES`, `ecdhCurve`, `set_ecdh_curve`).

### Installed runtime versions {#versions}

Rows like `Node.js versions installed` or `Java runtimes installed`. These cover every version pq-doctor finds under nvm, fnm, Volta, pyenv, uv, rbenv, rvm, asdf, SDKMAN!, Homebrew, Herd, the usual JDK locations, and bundled `jre`/`jbr`/`jdk` directories. For Java, the bundled search covers `/opt`, `/usr/share`, `/usr/local`, `/usr/lib/<triplet>/jvm`, `/usr/lib/jvm`, `/usr/java`, Snap (`current/jre`), Flatpak (`current/active/files/jre`), vendor state under `/var/lib/<app>`, Nix store entries whose name contains `jdk`/`openjdk`/`jre`, Homebrew Cellar kegs, and macOS `JavaVirtualMachines`. Set `PQ_DOCTOR_JAVA_HOMES` (colon- or semicolon-separated JDK homes, or parent directories) for a vendor layout pq-doctor cannot know; per-user runtimes outside the current user's `$HOME` are not scanned. **partly ready** means some are PQ and some aren't; **not PQ ready** means none are. Add `-v` to list each version with its verdict, TLS library, settings, version manager and path. **Fix**: remove the old versions, or point projects at a PQ one (`.nvmrc`, `.python-version`, `.ruby-version`, a toolchain).

### Java (JSSE) {#java}

From each runtime's `release` file and `conf/security/java.security` (or JDK 8's `lib/security/java.security`), and for a running service from the JDK its `/proc/<pid>/exe` shows plus its options: the command line, `@argfiles` and `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS`. JDK 25 from 25.0.5 and JDK 27+ turn on `X25519MLKEM768` by default (JEP 527); JDK 26 and earlier lines without the backport have no ML-KEM in TLS, unless a third-party provider such as Bouncy Castle bctls, Conscrypt or wolfJSSE is ahead of SunJSSE; pq-doctor names it and says **unknown**, because it can't tell what that build offers. A `jdk.tls.namedGroups` line (in `java.security`, a `-Djava.security.properties` file, or `-Djdk.tls.namedGroups=` on the command line) that leaves ML-KEM out makes the row **not PQ ready**. So do `jdk.tls.disabledAlgorithms` entries for X25519MLKEM768/MLKEM or TLS 1.3, and `jdk.tls.server.protocols`/`jdk.tls.client.protocols` that leave TLS 1.3 out. `java.security` `include` directives are followed; an unreadable or cyclic include makes the row unknown. Options are merged the way the JVM merges them: `JAVA_TOOL_OPTIONS`/`JDK_JAVA_OPTIONS` and `CLASSPATH` before the command line, `_JAVA_OPTIONS` after it, and a `-D` system property beats `java.security` whatever the order; `-Djava.security.properties==file` replaces the runtime's file, so its settings no longer count. The last definition in a properties file wins. For a `-jar` application and a wildcard classpath (`lib/*`), pq-doctor opens the jars (read-only and bounded), follows the manifest `Class-Path`, looks inside `BOOT-INF/lib`/`WEB-INF/lib` and checks each jar in a wildcard directory for Bouncy Castle, Conscrypt, wolfJSSE or OpenJSSE. A provider found this way makes the row **unknown** until its ML-KEM support is checked; a jar with no provider is judged by its runtime. An unreadable jar or directory keeps the row **unknown**, never a PQ default. On macOS pq-doctor reads the environment of listening JVMs it can see (`ps -E`); Windows process environments are not read, so a JVM without an explicit setting there is **unknown**: an environment override could enable or restrict ML-KEM. An override pq-doctor can't read (another user's `java.security`, a relative path it can't resolve) makes the row **unknown**, never a PQ default. **Fix**: JDK 25.0.5+ or 27+, put X25519MLKEM768 first in `jdk.tls.namedGroups`, or check the provider's ML-KEM support.

### Go programs {#go-cli}

pq-doctor reads the Go version embedded in the binaries it finds (`kubectl`, `gh`, `terraform`, `docker` and others). Go 1.24+ offers `X25519MLKEM768` by default. **Fix**: update the tool. Each one comes with its own Go.

- **`gh`** gets a real test: a connection is only PQ if the server accepts it too, so pq-doctor probes the hosts gh is logged in to (`~/.config/gh/hosts.yml`; `api.github.com` for github.com, the instance itself for GitHub Enterprise Server). `-v` lists each host. Today `api.github.com` refuses PQ groups, so gh's HTTPS calls are classical even though gh offers ML-KEM; git over SSH to github.com is already PQ. There's nothing to change on your machine.
- **`GODEBUG=tlsmlkem=0`** in the environment turns ML-KEM off in every Go program, so pq-doctor marks every Go CLI row not PQ ready when it's set. **Fix**: remove it from your shell profile.

### cloudflared {#cloudflared}

The Cloudflare Tunnel daemon. Releases from 2024 on use PQ key agreement to Cloudflare by default; older ones are **partly ready** (PQ only with `--post-quantum`). **Fix**: update `cloudflared`.

### Tailscale {#tailscale}

The control connection can be PQ, but the WireGuard data path has no PQ key exchange, so the row is **partly ready**. **Fix**: nothing in Tailscale today. Treat the tunnel as classical for traffic that must stay secret for years.

### IKEv2 / IPsec endpoint {#ike}

From `probe ike://host` (or `host:500`): one IKE_SA_INIT over UDP that offers classical groups plus ML-KEM-768/1024/512 as RFC 9370 additional key exchanges. **Post-quantum** when the responder picks an ML-KEM additional key exchange (or asks for ML-KEM as its only key exchange); **not PQ** when it picks a classical group only, or answers in IKEv1; **unknown** when it doesn't answer, rejects every proposal (NO_PROPOSAL_CHOSEN) or asks for a group pq-doctor doesn't offer. Read-only: no IKE_AUTH, no SA. An HTTPS row may say "likely <vendor>" from the appliance's default certificate or a `BIGipServer`/`NSC_` cookie; the fix then says the network team or the vendor owns the firmware upgrade. **Fix**: strongSwan 6.0+ `proposals = ...-x25519-ke1_mlkem768`; Libreswan 5.4+ `addke1=ml_kem_768` with `intermediate=yes`; appliances: the vendor's firmware. See [VPNs and appliances](../guides/vpn.md).

### strongSwan {#strongswan}

`scan` reads `swanctl.conf` (and `conf.d/*.conf`) and, for the stroke interface, `ipsec.conf`: each connection's IKE `proposals`. A connection whose every proposal has an ML-KEM additional key exchange (`ke1_mlkem768`) is **post-quantum**; ML-KEM alongside a classical proposal or `ke1_none` is **partly ready**; no `proposals` means the default, which has no ML-KEM. strongSwan before 6.0.0 has no ML-KEM at all. Per-connection rows with `--verbose`; root-only configs need `sudo`. **Fix**: upgrade to 6.0+ and add `ke1_mlkem768`.

### Libreswan {#libreswan}

`scan` reads `ipsec.conf` and `ipsec.d/*.conf`: each `conn`'s `ike=`. ML-KEM (`ml_kem_768`, as `addke1=` or the key exchange) makes a connection **post-quantum**; IKEv1 connections (`ikev2=no`) are **not PQ**. Libreswan before 5.4 has no ML-KEM. **Fix**: upgrade to 5.4+ (NSS 3.118.1+), add `addke1=ml_kem_768` and `intermediate=yes`.

### WireGuard {#wireguard}

`wg` is installed or `/etc/wireguard` exists. WireGuard's key exchange is Curve25519, so tunnels are **not PQ**. The row says how many peers set a `PresharedKey` (from `wg show all preshared-keys` as root, else from the wg-quick configs; key values are never kept): a PSK is a mitigation only if it was shared over a post-quantum channel. **Fix**: [Rosenpass](https://rosenpass.eu/), which sets the PSK from a post-quantum key exchange.

### VPN apps {#vpn}

macOS. VPN apps pq-doctor recognises, with what's known about their key exchange: WARP is PQ by default, Mullvad has a quantum-resistant setting, and WireGuard needs a pre-shared key (for example Rosenpass).

## Workstation

### Browsers {#browser}

Chrome, Edge, Brave, Opera, Vivaldi and Chromium (131+) and Firefox (132+; over HTTP/3 from 135) offer `X25519MLKEM768` by default. Older versions don't. **Safari** uses Apple's system TLS, so its verdict follows the OS, not Safari's own version: post-quantum on macOS 26+ (and iOS, iPadOS, visionOS 26+), classical before, even with Safari 26. **Fix**: update the browser; for Safari, update macOS.

### macOS system TLS {#macos-tls}

Apps that use `URLSession` or `Network.framework` offer `X25519MLKEM768` from macOS 26. **Fix**: update macOS.

### SSH keys {#ssh-keys}

The keys in `~/.ssh`. These are for authentication, not key exchange; OpenSSH 10.6+ supports `ssh-mldsa44-ed25519`, so there is nothing to switch on for the key-exchange verdict and the row is **info**. `--profile nist` adds the NIST classical tier and change dates for each key type, and the detail notes whether the installed OpenSSH supports `ssh-mldsa44-ed25519`. It turns **not PQ ready** only for keys that are weak even today: DSA, or RSA under 2048 bits. With `-v`, each key gets its own line: the file name, type, size and comment, weak keys first. **Fix**: replace those with Ed25519 or, where supported, `ssh-mldsa44-ed25519`.

### Docker containers {#docker-hint}

An **info** row: containers bring their own OpenSSL, so the host's verdict doesn't cover them. `-v` lists each running container and its image. **Fix**: `pq-doctor docker`, which audits each container from the inside.

### Listening services {#services}

Every process listening on a TCP port, and the TLS stack its binary carries. pq-doctor judges a service by its TLS library, not its language, so this row covers what the specific rows don't: Go services (Traefik, Caddy, Prometheus, Grafana, Vault, Consul, etcd, MinIO, ...), C and C++ daemons (HAProxy, Envoy, Postfix, your own), Rust services and anything on the JVM (Kafka, Elasticsearch, Tomcat, Spring, Scala and Kotlin apps). A listening JVM is judged by the runtime it actually ran (`/proc/<pid>/exe`), its `release` file and `-D` overrides, not by the `java` on `PATH`. Nothing is contacted: it reads the socket table (Linux `/proc/net/tcp{,6}`, macOS `lsof`, Windows `Get-NetTCPConnection`), each binary, and the libraries the process has loaded.

- **Go**: the Go release in the binary's build info. Go 1.24+ offers `X25519MLKEM768` by default, unless `GODEBUG=tlsmlkem=0` is in the process's environment (read on Linux) or in the build's default GODEBUG. A Go 1.24+ toolchain builds a module whose `go.mod` says `go 1.23` or older with `tlsmlkem=0`, so such a service is **not PQ ready** even with a new toolchain.
- **JVM** (the `java` launcher, or anything that loads `libjvm`): the JDK's `release` file. JDK 25.0.5+ or 27+ is PQ by default; earlier JDKs are **not PQ ready** unless a PQ provider such as Bouncy Castle is configured.
- **OpenSSL loaded as a shared library** (Linux `/proc/<pid>/maps`, macOS `lsof`): the version text inside the exact `libcrypto` the process loaded. 3.5+ is PQ unless the service pins its groups.
- **Statically linked**: OpenSSL's version text, rustls's crate version and provider (from the source paths Rust keeps for panic messages), BoringSSL, AWS-LC, wolfSSL. rustls 0.23.27+ with aws-lc-rs prefers `X25519MLKEM768` (0.23.22 to 0.23.26 support it at low priority: **partly ready**); rustls with ring is **not PQ ready**. These are marked *inferred*.
- **GnuTLS, wolfSSL, mbedTLS, BoringSSL, AWS-LC**: **unknown**. GnuTLS needs a leancrypto build and a priority string that enables the hybrid groups; wolfSSL turns ML-KEM on in its default build from 5.9.1, but what a service offers depends on its build. Probe the port to know.
- **Interpreters** (Node.js, Python, Ruby, PHP) point to their outbound and versions rows. Services with rows of their own (sshd, nginx, Apache, PostgreSQL on 5432, MySQL/MariaDB on 3306, Redis) are marked *covered above*. Binaries with no TLS library of their own are listed without a verdict: on Windows they use Schannel, on macOS Apple's TLS, or they don't do TLS at all.

Add `-v` to list each process with its ports, binary, stack and verdict; `--json` always has them under `items`. A service that is clearly **not PQ ready** and listens beyond loopback also gets a row of its own, like `traefik :443 (Go)`, so it shows without `-v`. Loopback-only services stay in the list as `info` ("local only"), with what was found in their binary: nothing outside the machine reaches them, so they don't count as PQ or not PQ. See [Local only](../guides/host-audit.md#local-only).

On Linux, seeing other users' processes needs root; without it the row counts the listening ports it couldn't attribute. pq-doctor looks at up to 64 processes, reads at most 128 MiB of each binary (Go build info is read straight from its section, whatever the size), and stops scanning after 20 seconds. Containers have their own network namespace: audit them with `pq-doctor docker`.

**Fix**: per stack: a Go 1.24+ build (and no `tlsmlkem=0`), JDK 25.0.5+ or 27+, the OS's OpenSSL 3.5+ and a restart, or rustls with aws-lc-rs. `heal` names the services for each step.

## Containers, orchestrators and outside view

### Container audit {#docker}

Rows from `pq-doctor docker` that pq-doctor couldn't turn into a full audit: the container isn't running, `docker exec` isn't allowed, or the container's architecture had no matching binary. A container that *was* audited shows its normal rows instead.

### Inside vs outside {#inside-outside}

With `--domain`, pq-doctor also probes your domain the way a visitor would and compares the two results. A row is red when the inside is PQ but the outside isn't, or the other way round. This usually means a CDN, load balancer or proxy in front of the box is doing TLS with its own settings. When the outside row identifies an appliance from its default certificate or a `BIGipServer`/`NSC_` cookie, the row names it and the fix says who owns it: appliance firmware or configuration (network team / vendor). **Fix**: upgrade or reconfigure whatever terminates TLS at the edge. See [one hop out](../guides/vpn.md#one-hop-out-appliances).

### AWS load balancer TLS policy {#aws-elb-policy}

Rows from `pq-doctor ecs`: one per HTTPS (ALB) or TLS (NLB) listener in front of an ECS service, judged from the listener's SSL policy name, without a connection (marked inferred). The listener itself is also probed at the load balancer's DNS name, as a [TLS endpoint](#tls) row.

- **PQ ready**: one of AWS's post-quantum policies, every one with a `PQ` part in its name (`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, the FIPS `…-FIPS-PQ-2025-09` ones, the CNSA 2.0 `…-CNSA2-…-FIPS-PQ-2026-07` ones). The `…-PQ-2025-09` ones offer `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` on TLS 1.3; TLS 1.2 clients still get a classical group. The CNSA 2.0 ones offer pure `MLKEM1024` and, for clients without it, `secp384r1`; under the default profile a client that offers only ML-KEM-768 gets `secp384r1` from them.
- **not PQ ready**: any other policy, including `ELBSecurityPolicy-2016-08`, which the CLI, CloudFormation and CDK still pick when none is given.
- **unknown**: the listener had no policy in the input.
- **Fix**: `aws elbv2 modify-listener --listener-arn <arn> --ssl-policy <PQ policy>`; `heal` names the PQ policy with the same TLS floor (and FIPS if it was FIPS). Policy list: [ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html), [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html).

### Service mesh mTLS {#mesh}

Rows from `pq-doctor mesh` (checks `mesh-istio`, `mesh-linkerd`, `mesh-consul`): the mesh's own mTLS between services, which a probe never sees. Every verdict is inferred from the control plane's version and configuration.

- **PQ ready**: the version supports ML-KEM *and* it is on. Istio 1.27+ with `COMPLIANCE_POLICY=pqc` on istiod (and on ztunnel in ambient mode); Linkerd 2.19+ (`edge-25.10.7` or later, or Buoyant Enterprise 2.19+), where ML-KEM-768 is the default; Consul 2.1+ whose mesh TLS lists `X25519MLKEM768` in `ECDHCurves` (or has a TLS 1.3 minimum and no list) both ways.
- **partly ready**: one side only: Istio with the policy on istiod but not on ztunnel; Consul with only incoming or outgoing TLS asking for it.
- **not PQ ready**: a version without it: Istio before 1.27, Linkerd 2.18 (`edge-25.4.4`) or earlier, Consul before 2.1.
- **unknown**: the version supports it but the configuration doesn't turn it on (Istio without `COMPLIANCE_POLICY=pqc`, Consul without `ECDHCurves`): the groups are then the proxies' build defaults, which pq-doctor can't see. Also a version pq-doctor couldn't read from an image tag, and Linkerd edge releases between 2.18 and 2.19.
- **info**: no Istio, Linkerd or Consul control plane in the namespaces looked in.
- **Fix**: per mesh, in the [orchestrators guide](../guides/orchestrators.md#service-meshes).

## Cloud accounts

Rows from [`pq-doctor cloud aws|gcp|azure`](../guides/cloud.md), judged from each resource's TLS settings, data-at-rest/key-custody metadata and the provider's documentation, without a connection (marked inferred). `--probe` adds a [TLS endpoint](#tls) row per public endpoint. ALB and NLB listeners are [AWS load balancer TLS policy](#aws-elb-policy) rows, as for `ecs`.

### CloudFront distribution {#aws-cloudfront}

- **PQ ready**: always. CloudFront offers `X25519MLKEM768` and `SecP256r1MLKEM768` on TLS 1.3 to viewers under every security policy, on by default since September 2025 ([AWS](https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support), [ciphers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html)). TLS 1.2 clients get a classical group; CloudFront to the origin is a separate connection.
- **partly ready**: a cache behavior's `ViewerProtocolPolicy` is `allow-all`, so plain HTTP is served too.
- **Fix**: `redirect-to-https` (or `https-only`) on every behavior.

### API Gateway custom domain {#aws-apigw-policy}

- **PQ ready**: a Regional or private domain with a `PQ` security policy (`SecurityPolicy_TLS13_1_2_PQ_2025_09`, `…_PFS_PQ_2025_09`, `…_FIPS_PFS_PQ_2025_09`): hybrid post-quantum key exchange ([policies](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html)).
- **not PQ ready**: any other policy (`TLS_1_0`, `TLS_1_2`, `SecurityPolicy_TLS13_1_3_2025_09`, ...).
- **unknown**: edge-optimized domains (no PQ policy is listed for them, and AWS doesn't say whether their CloudFront edge negotiates ML-KEM), or no policy in the input.
- **Fix**: `aws apigateway update-domain-name` with the PQ policy and `endpointAccessMode` `STRICT`; `heal` names the policy (FIPS if it was FIPS). Enhanced policies can't be combined with mutual TLS or HTTP API mappings.

### AWS KMS key {#aws-kms-key}

One row per KMS key, from `aws kms describe-key` (and rotation status when fetched). **PQ ready**: `SYMMETRIC_DEFAULT`/AES-256/HMAC-256+ (PQ-ready symmetric key against Grover; not an asymmetric signature/key-exchange key) and `ML_DSA_*`/`ML_KEM_*`/`SLH_DSA_*` key specs. **partly ready**: `AES_128`/`HMAC_224`. **not PQ ready**: `RSA_*`, `ECC_*`, `SM2` classical asymmetric key specs. **info**: key spec missing or not classified; rotation/state are in the detail. Metadata only; key custody and rotation are only as reported by the API. **Fix**: create a replacement key (symmetric AES-256 for encryption at rest, ML-DSA/ML-KEM where supported), enable rotation and re-encrypt/re-wrap data before retiring the old key.

### AWS S3 bucket encryption {#aws-s3-encryption}

One row per S3 bucket from `list-buckets` and `get-bucket-encryption`. **PQ ready**: explicit `AES256` (SSE-S3) or `aws:kms` (SSE-KMS, AES-256 data encryption with a symmetric KMS key). **info**: no explicit bucket encryption configuration (S3 applies SSE-S3 AES-256 by default to new objects since January 2023), not inspected, or an unrecognised algorithm. **Fix**: set default bucket encryption with `aws s3api put-bucket-encryption` (AES256 or a symmetric KMS key).

### AWS RDS storage encryption {#aws-rds-encryption}

One row per RDS DB instance from `describe-db-instances`. **PQ ready**: `StorageEncrypted=true` (AES-256 storage encryption with a symmetric KMS key). **not PQ ready**: `StorageEncrypted=false`. **info**: field missing from the input. **Fix**: encrypt a snapshot copy with a symmetric KMS key and restore a new encrypted instance, then cut over (`aws rds create-db-snapshot`, `copy-db-snapshot --encrypted --kms-key-id`, `restore-db-instance-from-db-snapshot`).

### AWS RDS cluster storage encryption {#aws-rds-cluster-encryption}

One row per RDS DB cluster (including Aurora) from `describe-db-clusters`. **PQ ready**: `StorageEncrypted=true` (AES-256 storage encryption with a symmetric KMS key). **not PQ ready**: `StorageEncrypted=false`. **info**: field missing from the input. **Fix**: encrypt a cluster snapshot/restore with a symmetric KMS key (`aws rds create-db-cluster-snapshot`, `aws rds restore-db-cluster-from-snapshot --kms-key-id <kms-key-arn>`), then cut over.

### AWS DynamoDB table encryption {#aws-dynamodb-encryption}

One row per DynamoDB table from `aws dynamodb list-tables` and `describe-table`. **PQ ready**: DynamoDB encrypts table data at rest with AES-256 using AWS owned keys by default (no `SSEDescription`), or with a symmetric KMS key when `SSEDescription` reports `SSEType=KMS` (the key ARN is in the detail). **not PQ ready**: `SSEDescription` reports encryption disabled or failed. **info**: a listed table has no `describe-table` output, or its SSE type is unclassified. **Fix**: enable server-side encryption with `aws dynamodb update-table --sse-specification Enabled=true,SSEType=KMS` and verify the symmetric KMS key, rotation and custody. Metadata only; key custody is not verified.

### AWS EFS encryption {#aws-efs-encryption}

One row per EFS file system from `describe-file-systems`. **PQ ready**: `Encrypted=true` (AES-256 with a symmetric KMS key; key id in detail). **not PQ ready**: `Encrypted=false`; encryption is set only at creation, so create an encrypted file system with a symmetric KMS key and migrate data. **info**: `Encrypted` missing. **Fix**: `aws efs create-file-system --encrypted --kms-key-id <key>` plus DataSync/controlled migration.

### AWS EBS volume encryption {#aws-ebs-volume-encryption}

One row per EBS volume from `aws ec2 describe-volumes`. **PQ ready**: `Encrypted=true` (AES-256 with a symmetric KMS key; key id in detail). **not PQ ready**: `Encrypted=false`; volume data and snapshots are unencrypted. **info**: `Encrypted` missing. **Fix**: snapshot the volume, copy the snapshot with `--encrypted --kms-key-id <key>`, create an encrypted volume in the same availability zone, attach/cut over, then delete the old volume and unencrypted snapshots.

### AWS EBS default encryption {#aws-ebs-default-encryption}

One row per region from `aws ec2 get-ebs-encryption-by-default`. **PQ ready**: enabled (new volumes and snapshots encrypted with AWS KMS symmetric keys, AES-256). **not PQ ready**: disabled. **Fix**: `aws ec2 enable-ebs-encryption-by-default --region <region>` (and optionally `aws ec2 modify-ebs-default-kms-key-id`); existing volumes need separate encryption.

### AWS SQS queue encryption {#aws-sqs-encryption}

One row per SQS queue from `aws sqs list-queues` and `get-queue-attributes`. **PQ ready**: SSE-KMS (`KmsMasterKeyId`, symmetric KMS key encrypting the message body with AES-256) or SSE-SQS (`SqsManagedSseEnabled=true` with SQS-managed keys). **not PQ ready**: `SqsManagedSseEnabled=false` with no `KmsMasterKeyId`. **info**: encryption attributes missing from the input; a listed queue with no `get-queue-attributes` output. **Fix**: `aws sqs set-queue-attributes --queue-url <url> --attributes '{"SqsManagedSseEnabled":"true"}'` or `--attributes '{"KmsMasterKeyId":"<kms-key-arn>"}'`; existing messages stay unencrypted until consumed or purged. Inferred from queue attributes; key custody is not verified.

### AWS SNS topic encryption {#aws-sns-encryption}

One row per SNS topic from `aws sns list-topics` and `get-topic-attributes`. **PQ ready**: `KmsMasterKeyId` configured (SSE-KMS with a symmetric KMS key encrypting messages at rest with AES-256). **not PQ ready**: no `KmsMasterKeyId` (SNS server-side encryption is opt-in). **info**: a listed topic with no `get-topic-attributes` output. **Fix**: `aws sns set-topic-attributes --topic-arn <arn> --attribute-name KmsMasterKeyId --attribute-value <kms-key-arn>`; verify the KMS key spec, rotation and custody. Inferred from topic attributes; key custody is not verified.

### AWS Redshift cluster storage encryption {#aws-redshift-encryption}

One row per Redshift cluster from `aws redshift describe-clusters`. **PQ ready**: `Encrypted=true` with a symmetric KMS key (AES-256 storage encryption; key id in detail). **not PQ ready**: `Encrypted=false`; snapshot and restore a new encrypted cluster with a symmetric KMS key. **info**: `Encrypted` missing from the input. **Fix**: take a snapshot, copy it with `--kms-key-id`, restore a new encrypted cluster and cut over.

### AWS ElastiCache replication group encryption {#aws-elasticache-encryption}

One row per ElastiCache replication group from `aws elasticache describe-replication-groups`. **PQ ready**: `AtRestEncryptionEnabled=true` with a symmetric KMS key (AES-256 at rest; key id in detail). **not PQ ready**: `AtRestEncryptionEnabled=false`; encryption at rest is set at creation, so create an encrypted replacement replication group and migrate. **info**: field missing from the input. **Fix**: `aws elasticache create-replication-group ... --at-rest-encryption-enabled --kms-key-id <kms-key-arn>`, migrate endpoints/data and retire the old group.

### AWS EBS snapshot encryption {#aws-ebs-snapshot-encryption}

One row per account-owned EBS snapshot from `aws ec2 describe-snapshots --owner-ids self`. **PQ ready**: `Encrypted=true` (AES-256 with a symmetric KMS key; key id in detail). **not PQ ready**: `Encrypted=false`; copy the snapshot with encryption using a symmetric KMS key and replace references. **info**: `Encrypted` missing from the input. **Fix**: `aws ec2 copy-snapshot --source-snapshot-id <id> --encrypted --kms-key-id <kms-key-arn>`, update AMI/launch-template/backup references and delete the old snapshot/AMIs.

### AWS OpenSearch domain encryption {#aws-opensearch-encryption}

One row per OpenSearch Service domain from `aws opensearch describe-domains`. **PQ ready**: `EncryptionAtRestOptions.Enabled=true` with a symmetric KMS key (AES-256 at rest; key id in detail). **not PQ ready**: `EncryptionAtRestOptions.Enabled=false`; snapshot/reindex into a replacement domain with encryption at rest and a symmetric KMS key. **info**: `EncryptionAtRestOptions.Enabled` missing from the input. **Fix**: `aws opensearch create-domain ... --encryption-at-rest-options Enabled=true,KmsKeyId=<kms-key-arn>`, restore or reindex data, cut over and delete the old domain.

### AWS ECR repository encryption {#aws-ecr-encryption}

One row per ECR repository from `aws ecr describe-repositories`. **PQ ready**: `encryptionConfiguration.encryptionType` `AES256` (default) or `KMS` with a symmetric KMS key (key ARN in detail); container image layers are encrypted at rest with AES-256. **info**: encryption configuration missing or unclassified. Metadata only; key custody is not verified.

### Google Cloud load balancer SSL policy {#gcp-ssl-policy}

One row per target HTTPS or SSL proxy, from its SSL policy's `postQuantumKeyExchange` ([Google](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls)).

- **PQ ready**: `ENABLED`; or `DEFAULT` / no SSL policy, from November 2026 (Google turned `X25519MLKEM768` on by default during October 2026).
- **not PQ ready**: `DEFERRED` (held off until October 2027); `DEFAULT` before October 2026.
- **unknown**: `DEFAULT` during October 2026; a policy missing from the input; a value pq-doctor doesn't know.
- **Fix**: `gcloud compute ssl-policies update <policy> --post-quantum-key-exchange=ENABLED`.

### Google Cloud Storage bucket encryption {#gcp-bucket-encryption}

One row per bucket from `gcloud storage buckets list`. **PQ ready**: Google Cloud Storage encrypts bucket data at rest with AES-256 (Google-managed keys by default); the detail names the CMEK key when `encryption.defaultKmsKeyName`/`default_kms_key` is set and asks you to verify its algorithm, custody and rotation. Inferred default-encryption fact; bucket permissions and CMEK configuration are not verified.

### Google Cloud Compute disk encryption {#gcp-disk-encryption}

One row per disk from `gcloud compute disks list`. **PQ ready**: Compute Engine encrypts disks at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key from `diskEncryptionKey.kmsKeyName`/`kms_key_name` when configured and asks you to verify the Cloud KMS key algorithm, custody and rotation. Inferred; snapshot encryption and key custody are not verified.

### Google Cloud KMS key {#gcp-kms-key}

One row per Cloud KMS key from live `gcloud kms locations list` / `keyrings list` / `keys list` enumeration or saved `gcloud kms keys list` output. **PQ ready**: `GOOGLE_SYMMETRIC_ENCRYPTION`, `AES_256`, `HMAC_SHA256`+ and `PQ_*`/`ML_DSA*`/`ML_KEM*`/`SLH_*` algorithms. **partly ready**: `AES_128`/`HMAC_224`. **not PQ ready**: `RSA_*`/`EC_SIGN_*`/`EC_DECRYPT_*` classical asymmetric algorithms. **info**: algorithm missing/unknown. Detail carries purpose, primary state and rotation period; no key material is read.

### Google Cloud SQL instance encryption {#gcp-cloudsql-encryption}

One row per Cloud SQL instance from `gcloud sql instances list`. **PQ ready**: Cloud SQL encrypts data at rest with AES-256 using Google-managed keys by default; CMEK key references (`diskEncryptionConfiguration.kmsKeyName`) are named for verification. Inferred; backups and key custody are not verified.

### Google Cloud BigQuery dataset encryption {#gcp-bigquery-encryption}

One row per dataset from `gcloud bigquery datasets list`. **PQ ready**: BigQuery encrypts dataset data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key when `defaultEncryptionConfiguration.kmsKeyName` is set and asks you to verify its algorithm, custody and rotation. Inferred; dataset permissions and CMEK configuration are not verified.

### Google Cloud Spanner instance encryption {#gcp-spanner-encryption}

One row per instance from `gcloud spanner instances list`. **PQ ready**: Spanner encrypts instance data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key from `encryptionConfig.kmsKeyName` when configured and asks you to verify its algorithm, custody and rotation. Inferred; backups and key custody are not verified.

### Google Cloud Filestore instance encryption {#gcp-filestore-encryption}

One row per Filestore instance from `gcloud filestore instances list`. **PQ ready**: Filestore encrypts data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key when `kmsKeyName` is configured and asks you to verify its algorithm, custody and rotation. Inferred; backups and key custody are not verified.

### Google Cloud Bigtable instance encryption {#gcp-bigtable-encryption}

One row per Bigtable instance from `gcloud bigtable instances list`. **PQ ready**: Bigtable encrypts data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key from `encryptionConfig.kmsKeyName` when configured and asks you to verify its algorithm, custody and rotation. Inferred; backups and key custody are not verified.

### Google Cloud Firestore database encryption {#gcp-firestore-encryption}

One row per Firestore database from `gcloud firestore databases list`. **PQ ready**: Firestore encrypts data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key when `cmekConfig.kmsKeyName` (or `defaultEncryptionConfiguration.kmsKeyName`) is configured and asks you to verify its algorithm, custody and rotation. Inferred; backups and key custody are not verified.

### Google Cloud Compute snapshot encryption {#gcp-snapshot-encryption}

One row per snapshot from `gcloud compute snapshots list`. **PQ ready**: Compute Engine encrypts snapshot data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key from `snapshotEncryptionKey.kmsKeyName`/`kms_key_name` when configured and asks you to verify the Cloud KMS key algorithm, custody and rotation. Inferred; key custody is not verified.

### Google Cloud AlloyDB cluster encryption {#gcp-alloydb-encryption}

One row per AlloyDB cluster from `gcloud alloydb clusters list`. **PQ ready**: AlloyDB encrypts cluster data at rest with AES-256 using Google-managed keys by default; the detail names the CMEK key from `encryptionConfig.kmsKeyName` (or `encryptionInfo.kmsKeyVersions`) when configured and asks you to verify the Cloud KMS key algorithm, custody and rotation. **info**: `encryptionInfo.encryptionType=CUSTOMER_MANAGED_ENCRYPTION` without the KMS key in the input. Inferred; backups and key custody are not verified.

### Azure Front Door TLS key exchange {#azure-afd-tls}

Front Door Standard and Premium endpoints and custom domains ([Microsoft](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy)).

- **PQ ready**: default `*.azurefd.net` domains (always Standard); custom domains whose `serverTlsGroupPolicy` is `Standard` (the default) or `Enhanced`, or `Custom` with at least one hybrid group (`SecP256r1MLKEM768`, `X25519MLKEM768`, `SecP384r1MLKEM1024`).
- **not PQ ready**: `Custom` with only classical groups.
- **Fix**: the domain's TLS key exchange policy back to Standard, or a hybrid group added to the Custom list.

### Azure Application Gateway TLS policy {#azure-appgw-policy}

One row per gateway with an HTTPS listener, and one per SSL profile ([Microsoft](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview)).

- **not PQ ready**: no TLS 1.3, which hybrid ML-KEM needs: v1 SKUs, the 2015 and 2017 predefined policies, v1 `Custom` policies, and old gateways with no policy (default `AppGwSslPolicy20150501`).
- **unknown**: TLS 1.3 (v2 with `AppGwSslPolicy20220101`, `20220101S` or `CustomV2`): Microsoft documents no post-quantum key exchange for Application Gateway. `pq-doctor probe` a listener to see what it negotiates.
- **Fix**: v2 and a 2022 or CustomV2 policy (the precondition); for post-quantum key exchange today, Front Door in front of it.

### Azure App Service {#azure-appservice-tls}

App Service and Function apps ([Microsoft](https://learn.microsoft.com/en-us/azure/app-service/overview-tls)).

- **PQ ready**: in public Azure, App Service's front end negotiates `X25519MLKEM768` with TLS 1.3 clients, platform-managed, with no setting.
- **partly ready**: `httpsOnly` is off, so plain HTTP is served too. **Fix**: `az webapp update --https-only true`.
- **unknown**: Functions on Azure Container Apps (not covered), an App Service Environment (not named), a sovereign cloud.

### Azure Key Vault key {#azure-keyvault-key}

One row per Key Vault key from `az keyvault key show` (metadata only: `kid`, `kty`, `key_ops`, attributes; never private key material or secrets). **PQ ready**: `ML-DSA`, `ML-KEM`, `SLH` key types. **not PQ ready**: `RSA`, `RSA-HSM`, `EC`, `EC-HSM` classical asymmetric keys. **info**: `oct` symmetric keys (verify 256-bit AES), missing or unclassified key type. **Fix**: create/import a post-quantum or symmetric replacement key, rotate references and re-encrypt/re-wrap data.

### Azure Storage account encryption {#azure-storage-encryption}

One row per Storage account from `az storage account list`. **PQ ready**: encryption enabled for the services with platform-managed `Microsoft.Storage` keys (AES-256). **info**: customer-managed Key Vault keys configured (verify the Key Vault key type/custody), missing encryption services or enabled flags. **not PQ ready**: an encryption service is disabled. **Fix**: enable AES-256 encryption for every service and verify key source/custody.

### Azure managed disk encryption {#azure-disk-encryption}

One row per managed disk from `az disk list`. **PQ ready**: `encryption.type` `EncryptionAtRestWithPlatformKey` (platform-managed keys, AES-256). **info**: customer-managed Key Vault key encryption (verify the Key Vault key type/custody), missing encryption metadata (platform-managed encryption is the default), or Azure Disk Encryption guest encryption.

### Azure SQL database TDE {#azure-sql-encryption}

One row per user database from `az sql db tde show`. **PQ ready**: TDE `status` is `Enabled` (Azure SQL Database encrypts data at rest with AES-256 via Transparent Data Encryption; the key protector, service-managed or customer-managed Key Vault key, is not reported by this metadata call and should be verified). **not PQ ready**: `status` is `Disabled`. **info**: status missing or unrecognised. **Fix**: `az sql db tde set --resource-group <rg> --server <server> --database <db> --status Enabled`, then verify the key protector's custody and rotation.

### Azure Cosmos DB account encryption {#azure-cosmosdb-encryption}

One row per account from `az cosmosdb list`. **PQ ready**: Cosmos DB encrypts data at rest with AES-256 using Microsoft-managed keys by default; the detail asks you to verify key custody and any customer-managed migration. **info**: `keyVaultKeyUri` configures a customer-managed Key Vault key; verify that key's type, custody and rotation. Inferred from account metadata; data and key material are not read.

### Azure PostgreSQL flexible server encryption {#azure-postgres-encryption}

One row per Azure Database for PostgreSQL Flexible Server from `az postgres flexible-server list`. **PQ ready**: service-managed AES-256 encryption at rest is the default (also when `dataEncryption` is absent or `SystemManaged`); verify backups and key custody. **info**: a customer-managed Key Vault key (`dataEncryption.type` `AzureKeyVault` or `primaryKeyUri`) is configured, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation; an unclassified data-encryption type is also `info`. Inferred from server metadata; data and key material are never read.

### Azure MySQL flexible server encryption {#azure-mysql-encryption}

One row per Azure Database for MySQL Flexible Server from `az mysql flexible-server list`. **PQ ready**: service-managed AES-256 encryption at rest is the default (also when `dataEncryption` is absent or `SystemManaged`); verify backups and key custody. **info**: a customer-managed Key Vault key (`dataEncryption.type` `AzureKeyVault` or `primaryKeyUri`) is configured, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation; an unclassified data-encryption type is also `info`. Inferred from server metadata; data and key material are never read.

### Azure Container Registry encryption {#azure-acr-encryption}

One row per Azure Container Registry from `az acr list`. **PQ ready**: ACR encrypts images and metadata at rest with AES-256 using platform-managed keys by default; verify key custody/rotation and any customer-managed key migration. **info**: a customer-managed Key Vault key (`encryption.keyVaultProperties.keyIdentifier`) is configured; verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation. Inferred from registry metadata; key material is never read.

### Azure Cache for Redis encryption {#azure-redis-encryption}

One row per Azure Cache for Redis cache from `az redis list`. **PQ ready**: Basic/Standard C2+ and Premium/Enterprise SKUs encrypt disks with Microsoft-managed keys by default (inferred); data in memory is not service-encrypted, so encrypt sensitive values in the application. **not PQ ready**: Basic/Standard C0/C1 SKUs have no disk encryption; move to a supported SKU/Azure Managed Redis or encrypt in the application. **info**: a metadata-reported customer-managed key (Enterprise/Enterprise Flash) is configured (verify the Key Vault key (RSA), custody and rotation), or SKU metadata is missing. Azure Cache for Redis is on a retirement timeline; prefer Azure Managed Redis where possible.

### Azure Service Bus namespace encryption {#azure-servicebus-encryption}

One row per Service Bus namespace from `az servicebus namespace list`. **PQ ready**: Premium namespaces use Microsoft-managed keys with Azure Storage Service Encryption for data at rest by default (inferred); verify key custody/rotation and customer-managed key requirements. **info**: customer-managed Key Vault key configured (`properties.encryption.keySource=Microsoft.KeyVault` or `keyVaultProperties`): data is encrypted with the Microsoft-managed key wrapped by the customer-managed key; verify the Key Vault key type, custody and rotation (infrastructure double encryption is noted when `requireInfrastructureEncryption=true`); non-Premium tiers or missing metadata are also `info` because at-rest encryption metadata is not reported for them.

### Cloud certificates {#cloud-cert}

Info rows, one per managed certificate (ACM, Google Certificate Manager and Compute SSL certificates, Azure Key Vault): key algorithm and size, expiry, state, in use. Not a verdict: `--profile nist` reports each certificate key's NIST classical tier and change date, and key exchange is what protects recorded traffic. Metadata only, never a private key; each is a certificate in [`--cbom`](cbom.md).

## Packet captures

### Connections in a capture {#pcap}

Rows from `pq-doctor pcap`: one per server and protocol (`tls <name>:<port>`, `quic <name>:<port>`, `ssh <name or ip>:<port>`; servers without a name in their handshake are named from DNS answers and other connections' SNI). QUIC handshakes are read from Initial packets, decrypted with the keys anyone can derive from the client's connection ID. Identical connections are counted, not repeated: `-v` lists each kind of connection in a row with its count, and `--json` lists every connection under `connections`. A summary above the rows lists the clients that offered only classical key exchange (by process on macOS pktap captures, else by JA4 fingerprint) and the servers that refused ML-KEM. pq-doctor reads the cleartext start of each connection: the groups the client offered (TLS `supported_groups` and `key_share`, SSH KEXINIT) and the one the server chose (ServerHello, HelloRetryRequest, TLS 1.2 ServerKeyExchange).

- **PQ ready**: the server chose a hybrid ML-KEM group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) or SSH key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`).
- **not PQ ready**: at least one connection was classical. The detail says which side wasn't ready: `client offered X25519MLKEM768 but server chose X25519` (fix the server), or `client offered only classical groups` (fix the client).
- **unknown**: only one direction of the handshake was captured, and the client offered ML-KEM.
- **info**: connections that started before the capture. With a handshake to the same server elsewhere in the capture, they join that server's row with its server-side verdict, marked inferred (not PQ ready when the server refused ML-KEM; info when it accepts it, since this connection's client wasn't seen). The rest share one `started before the capture` row; `--probe` checks their named servers directly. QUIC rows are judged from Initial packets when present, and fall back to `quic (UDP/443)` info rows only when the Initial handshake is missing or unreadable.
- **info**, QUIC: `quic (UDP/443)` counts QUIC connections without a verdict, with the reason: no Initial packet in the capture (the connection started before it), an incomplete ClientHello, or a QUIC version other than 1 and 2.
- **Fix**: server side, the same as a [TLS endpoint](#tls) or [SSH endpoint](#ssh): a TLS library with ML-KEM and no pinned group list, or OpenSSH 9.9+. Client side: update the device's OS, app or firmware, or ask the vendor. See [Check any device from a packet capture](../guides/pcap.md).

### Container images {#image}

Rows from `pq-doctor image` (and `docker --no-exec`) that aren't one of the usual checks. Every verdict is inferred from a version found in the image's files; nothing in the image ran.

- **Image OS** (info): the distribution and release from `/etc/os-release`, which decides the base image to rebuild on.
- **OpenSSL (*path*)**: an OpenSSL library outside the system library directories (bundled with an application). Judged like the system one: OpenSSL 3.5+ offers X25519MLKEM768 by default.
- ***name* (OpenSSL linked in)**: an executable that carries its own OpenSSL rather than using the system library (a static build). The version inside it decides. **Fix**: rebuild it against OpenSSL 3.5+, or link the system library of a newer base image.
- **TLS library** (info): no OpenSSL library in the image (scratch and distroless images, single static binaries). Static Go binaries carry their own TLS: see their `go-cli` rows. An RPM database isn't read, which the row says when there is one.

The system OpenSSL, runtimes and Go binaries of an image use their usual checks (`system-openssl`, `outbound-node`, `outbound-python`, `outbound-ruby`, `outbound-php`, `outbound-curl`, `java`, `go-cli`), and the fix plan tells you to rebuild on a newer base rather than upgrade inside the image.

### Mobile app packages {#app}

Rows from `pq-doctor app`: a summary row (`app <id> (Android)` or `(iOS)`, `(macOS)`), then one row per TLS stack the package ships or relies on, with the files where it was found as items under `-v`.

- **PQ ready**: the stack offers X25519MLKEM768 by default at this version: Apple system TLS with a minimum OS of 26, Flutter with Dart 3.13.7 / 3.14+, Cronet 133+, conscrypt-android 2.7.0+, Go 1.24+, OpenSSL 3.5+.
- **partly ready**: Apple system TLS when the app also supports OS versions before 26 (those devices connect classically); App Transport Security exceptions or Android cleartext settings that allow plain HTTP.
- **not PQ ready**: an older version of one of those stacks, or Secure Transport (Apple's legacy TLS API, which won't support quantum-secure TLS).
- **unknown**: Android's platform TLS (OkHttp, HttpsURLConnection), whose ML-KEM default comes with Conscrypt module updates and varies by device; Cronet from Google Play services; Unity, .NET, Mbed TLS, wolfSSL, GnuTLS; or a version pq-doctor couldn't find.
- **info**: the summary, the network security config (pins don't limit the key exchange), Bouncy Castle, React Native, and ATS exceptions that only lower the minimum TLS version.
- **Fix**: update the stack in the row (Flutter, Cronet, Conscrypt, OpenSSL, Go), move Secure Transport code to URLSession or Network.framework, raise the minimum OS when you can, and remove plain-HTTP exceptions. Check real devices with `pq-doctor pcap`. See [Check a mobile app](../guides/apps.md).

## Source code

### Source code and IaC (PHP, Node, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation) {#code}

Rows from `pq-doctor code`: a read-only, offline audit of source, infrastructure-as-code and deployment configs across PHP/Laravel, Node.js/JavaScript/TypeScript, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation, Dockerfiles, Compose, Kubernetes manifests/Ingress annotations, Helm values and nginx/Apache/HAProxy configs. It reads source files, manifests (`composer.json`/`composer.lock`, `package.json`, `.nvmrc`/`.node-version`, `go.mod`, `pom.xml`, `build.gradle`, `Package.swift`, `.swift-version`, `Podfile`, `pyproject.toml`, `.python-version`, `Gemfile`, `.ruby-version`, `Cargo.toml`), Java `.properties`/`java.security`, Terraform `.tf`, CloudFormation YAML/JSON templates, deployment configs and `openssl*.cnf` files; it skips `vendor/`, `node_modules/`, virtualenvs, `Pods`, `Carthage`, `target/`, build output, test directories, `_test`/`_spec` test files and Go `_test.go` files, never reads `.env` or `.tfvars`, and changes nothing. A code report shows source evidence and does not prove a negotiated handshake.

- **`code-crypto-inventory` (not PQ ready / partly ready)**: classical public-key crypto code across PHP, Node/TypeScript, Go, Java, Kotlin, Python, Ruby, Rust, Bash, C, Swift, Objective-C and Terraform: RSA/ECDSA/EC/EdDSA/DSA/ECDH key generation or signing APIs, `tls_private_key` algorithms, and classical JWT/JOSE and COSE signing algorithms (`RS*`, `PS*`, `ES*`, `EdDSA`, COSE numeric codes such as `-7`, `-35`, `-48`, `-257`), including curve/algorithm maps such as `'P-256' => 'ES256'`. With `--profile nist`, each JOSE/COSE identifier is looked up in the NIST mapping (`jose_algorithms` / `cose_algorithms`). Not PQ ready when no PQ calls or packages are present; partly ready when PQ calls/packages and classical uses coexist. It is source inventory only (keys and runtime algorithms are not verified), ignores comments/docblocks/description strings and skips dependencies/tests. **Fix**: migrate signatures to ML-DSA and key establishment to ML-KEM where supported, dual-sign during migration, then verify key files with `pq-doctor keys` and live endpoints with `pq-doctor signatures`.
- **`code-data-at-rest` (pq / partly ready / not PQ ready / info)**: source/config references for symmetric encryption at rest: crypto API cipher strings across PHP/Node/Java/Kotlin/Python/Ruby/Go/Rust/Swift/Objective-C/C, Laravel `config/app.php` `cipher`, Kubernetes `EncryptionConfiguration` providers (`aesgcm`/`secretbox` 256-bit = pq, `aescbc` = info, `identity` = not PQ ready), Terraform/CloudFormation/JSON storage encryption flags (`storage_encrypted`, `encrypted`, `at_rest_encryption_enabled`, `sse_algorithm`, `kms_key_id`), InnoDB/Rails/Django field-encryption settings. AES-256/ChaCha20 are `pq`; AES-128/192 and Fernet are `partly ready`; ECB/3DES/RC4/Blowfish and explicitly disabled storage encryption are `not PQ ready`; runtime key lengths and provider-managed settings are `info`. Static evidence only: key generation, rotation, custody and deployed storage encryption are not verified. **Fix**: use AES-256-GCM/ChaCha20-Poly1305 (or AES-256-CBC with a MAC and 32-byte keys), enable storage encryption with AES-256 or a PQ-capable KMS, and verify with provider tooling.
- **`code-key-custody` (pq / partly ready / not PQ ready / info)**: KMS/HSM/Vault/PKCS#11/keystore and secret-store references. Explicit key specs are graded (ML-DSA/ML-KEM/SLH-DSA, `SYMMETRIC_DEFAULT`, AES-256 = pq; AES-128 = partly ready; RSA/EC/Ed25519 = not PQ ready); generic KMS/HSM/Vault/PKCS#11/keystore/secret-store usage, disabled key rotation and keystore/truststore files (`.p12`, `.pfx`, `.jks`, `.jceks`, `.bcfks`, `*.keystore`, `*.truststore`) are `info`. Files are inventoried by path only and never opened; provider key specs, custody, rotation and contents are not verified; code-signing/notarization references are inventoried separately by `code-signing`. **Fix**: migrate classical asymmetric KMS/HSM keys to ML-DSA/ML-KEM where supported (or AES-256 for encryption at rest), inspect keystores with `keytool`/`openssl pkcs12` without exposing passwords, and enable key rotation.
- **`code-cloud-tls` (not PQ ready / partly ready / info)**: block-aware cloud deployment-config TLS checks for Terraform `.tf`, CloudFormation YAML/JSON templates, Kubernetes YAML and Helm `values*.yaml`: CloudFront `viewer_protocol_policy`/`ViewerProtocolPolicy` (`allow-all` = partly ready, `http-only` = not PQ ready), `origin_protocol_policy`/`OriginProtocolPolicy` `http-only`, legacy CloudFront minimum protocol versions (`SSLv3`/`TLSv1`/`TLSv1_2016`/`TLSv1.1_2016` = not PQ ready; older TLS 1.2 policies = partly ready), ALB/NLB HTTPS/TLS listeners missing `ssl_policy`/`SslPolicy` (inferred default `ELBSecurityPolicy-2016-08`), plaintext HTTP listeners, Kubernetes ingress annotations that disable `ssl-redirect` or allow HTTP, Gateway HTTP listeners, Ingress without `spec.tls` (info), and Helm values disabling ingress TLS or redirect. Explicit ELB `ssl_policy`/`SslPolicy` values are reported by `code-terraform-tls`/`code-cloudformation-tls` (including classical TLS 1.3 non-PQ policies). Provider defaults and deployment effects are `(inferred)` from config; deployed settings are not verified. **Fix**: set PQ ALB/NLB policies, CloudFront redirect-to-https/https-only with a current minimum protocol version, Ingress/Gateway/Helm TLS and redirects, then verify with `cloud aws --online`, `k8s` or `probe`.
- **`code-cloud-storage` (not PQ ready / info)**: block-aware cloud deployment-config encryption defaults: Terraform/CloudFormation RDS instances/clusters without `storage_encrypted`/`StorageEncrypted`, EBS volumes and EC2 block devices without `encrypted`/`Encrypted`, `aws_ebs_encryption_by_default.enabled = false`/omitted (not PQ ready, inferred defaults), and S3 buckets without an explicit encryption configuration (info: AWS applies SSE-S3 AES-256 by default to new objects since January 2023, inferred). Explicit `storage_encrypted = false`/`encrypted = false` remain in `code-data-at-rest`; KMS key specs remain in `code-key-custody`. Static config evidence only; deployed encryption and key custody are not verified. **Fix**: set `storage_encrypted`/`StorageEncrypted` and `encrypted`/`Encrypted` with a symmetric KMS key, enable EBS default encryption, configure explicit S3 SSE-S3/SSE-KMS, use PQ/symmetric KMS specs, and verify with `pq-doctor cloud aws --online` or provider tooling.
- **`code-signing` (pq / partly ready / not PQ ready / info)**: code-signing and notarization commands/config: Apple `codesign`/`notarytool`/`stapler`/Xcode signing settings, Windows `signtool`/`osslsigncode`/`pesign`, Android `apksigner`/Gradle `signingConfigs`, Java `jarsigner`, GPG/OpenPGP, `ssh-keygen -Y sign`, `cosign`/`notation`, OpenSSL detached signing, package signing (`rpmsign`/`debsign`/`minisign`/`signify`), Electron Builder/Tauri configs, and explicit signing-key/signature algorithms (`keyAlgorithm`, `sigalg`, `--default-new-key-algo`/`Key-Type`, `key-type`). Explicit ML-DSA/SLH-DSA is `pq`; explicit RSA/EC/ECDSA/EdDSA/Ed25519/DSA is `not PQ ready`; mixed config is `partly ready`; tooling/config without a visible key algorithm is `info` with verification guidance. Source/config evidence only: signing keys, certificates, HSM/KMS custody, notarization services and signed artifacts are not verified; inspect certificates with `pq-doctor keys` (it labels the EKU `codeSigning`). **Fix**: migrate code-signing keys/certificates to ML-DSA/SLH-DSA where supported, dual-sign during migration, keep signing keys in an HSM/KMS with rotation, and verify signed artifacts with the platform verifier.
- **`code-mtls` (info)**: server-side mTLS/client-certificate configuration: nginx `ssl_verify_client` (`on`/`optional`) and `ssl_client_certificate`/`ssl_trusted_certificate`, Apache `SSLVerifyClient`, HAProxy `verify required|optional`, Kubernetes ingress-nginx `auth-tls-verify-client`, Envoy/Istio `require_client_certificate: true`, Node `requestCert: true`, Python `CERT_REQUIRED`/`CERT_OPTIONAL`, Go `RequireAndVerifyClientCert`/`VerifyClientCertIfGiven`/`RequireAnyClientCert`/`RequestClientCert`, Java `setNeedClientAuth`/`setWantClientAuth`, rustls `with_client_cert_verifier`/`WebPkiClientVerifier`, and OpenSSL `SSL_VERIFY_PEER`/`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`. Always `info`: CA/client-certificate files, their algorithms, trust stores and runtime enforcement are not verified; inspect certificates with `pq-doctor keys` and observe live client-certificate requests with `pq-doctor signatures`/`probe`. **Fix**: inspect the referenced CA/client certificates, plan migration of client certificates and issuing CAs to ML-DSA/SLH-DSA where supported, keep client keys in an HSM/KMS, and confirm live `CertificateRequest` schemes with `signatures`.
- **`code-ssh`**: OpenSSH server/client configuration inventory from `sshd_config`/`ssh_config` and `.d` drop-ins. Explicit `KexAlgorithms` lists are graded `pq` when only hybrid ML-KEM/sntrup algorithms are listed, `partial` when PQ and classical/unknown algorithms are mixed, `not_pq` when only classical algorithms are listed and `unknown` when unrecognised; `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` are graded the same way using ML-DSA/SLH-DSA vs RSA/ECDSA/Ed25519 signature names. `HostKey` file paths, lists using OpenSSH `+`/`-`/`^` modifier prefixes and configs with no explicit algorithm directives are `info` (runtime defaults and host keys are not verified); `Match` blocks and `Include` targets are not resolved, and `Ciphers`/`MACs` are out of scope. **Fix**: put `mlkem768x25519-sha256` first in `KexAlgorithms`, add/select ML-DSA host and user keys where supported, and confirm the deployed endpoint with `scan`/`probe`.
- **`code-pq-crypto` (info)**: post-quantum crypto calls or packages found in code: PHP `ML-DSA-65` (`mldsa65_sign`/`mldsa65_verify`/`mldsa65_seed_keypair`), ML-KEM calls and `paragonie/pqcrypto_compat`; Node/TypeScript `ml-kem-768`/`ml-kem-1024`/`ml-dsa-65`, `@noble/post-quantum`, `crystals-kyber`; Go `crypto/mlkem`, `crypto/mldsa`, `crypto/hpke` or Cloudflare CIRCL; Java `ml-kem`/`ml_kem`, `ml-dsa`/`ml_dsa`, Kyber, Dilithium, SPHINCS, Bouncy Castle PQC, `liboqs`/`pqcrypto`; Python `pqcrypto`, `oqs`/`liboqs`, `kyber_py`, `dilithium_py`, `ml_kem`/`ml_dsa`; Ruby `oqs`/`liboqs`, `pqcrypto`, `ml_kem`/`ml_dsa`; Rust `ml-kem`/`ml_kem`, `ml-dsa`/`ml_dsa`, `pqcrypto`, `oqs`, `fips203`/`fips204`, CIRCL; Bash/C/Swift/Kotlin/Objective-C/Terraform/CloudFormation/deployment configs `ml-kem`/`ml_kem`, `ml-dsa`/`ml_dsa`, Kyber, Dilithium, SPHINCS, liboqs, pqcrypto. This is not a key-exchange verdict; key exchange is checked by the runtime commands.
- **`code-php-tls` (not PQ ready)**: PHP hard-codes a TLS protocol below 1.3 (`STREAM_CRYPTO_METHOD_TLSv1_2_*`, `CURLOPT_SSLVERSION`), or `CURLOPT_SSL_EC_CURVES` without `X25519MLKEM768`. **Fix**: remove the pin and let PHP/curl use the runtime defaults (or include TLS 1.3 and `X25519MLKEM768`), then upgrade the runtime's OpenSSL to 3.5+.
- **`code-node-tls` (not PQ ready)**: Node/TypeScript sets `maxVersion` below TLS 1.3, `secureProtocol` to a legacy TLS method, or `ecdhCurve`/`DEFAULT_ECDH_CURVE` to classical curves without `X25519MLKEM768`. **Fix**: remove the pin (or include TLS 1.3 and `X25519MLKEM768`), then upgrade Node to **24.x LTS** or **22.20+ LTS** (bundled OpenSSL 3.5+).
- **`code-go-tls` (not PQ ready)**: Go sets `MaxVersion` below `tls.VersionTLS13`, `CurvePreferences` without `tls.X25519MLKEM768`, or `tlsmlkem=0`/`tlskyber=0` (including `//go:debug`). **Fix**: remove the pin (or include `tls.VersionTLS13` and `tls.X25519MLKEM768`), then build with Go 1.24+.
- **`code-java-tls` (not PQ ready)**: Java sets `jdk.tls.client.protocols`/`jdk.tls.server.protocols`/`https.protocols` below TLS 1.3, pins `jdk.tls.namedGroups` without `X25519MLKEM768`, disables TLS 1.3 or hybrid ML-KEM in `jdk.tls.disabledAlgorithms`, or uses `SSLContext.getInstance`/`setProtocols` below TLS 1.3. **Fix**: remove the pin, upgrade the JVM/JRE to JDK 25.0.5+ or 27+ (JEP 527), then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-python-tls` (not PQ ready)**: Python sets `maximum_version` below TLS 1.3, uses `ssl.PROTOCOL_TLSv1_2`/older, or sets `OP_NO_TLSv1_3`. **Fix**: remove the pin, upgrade the Python runtime's OpenSSL to 3.5+, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-ruby-tls` (not PQ ready)**: Ruby sets `max_version`/`ssl_version` below TLS 1.3 or `OP_NO_TLSv1_3`. **Fix**: remove the pin, upgrade Ruby's OpenSSL to 3.5+, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-rust-tls` (not PQ ready)**: Rust restricts rustls `with_protocol_versions` below TLS 1.3, sets `max_protocol_version`/`max_proto_version` below TLS 1.3, or disables TLS 1.3 with `NO_TLSV1_3`. **Fix**: remove the pin and use rustls **0.23.27+** with aws-lc-rs/ML-KEM or **OpenSSL 3.5+**, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-openssl-conf` (not PQ ready)**: an `openssl*.cnf` in the repository sets `Groups`/`Curves` without ML-KEM. **Fix**: remove the override or put `X25519MLKEM768` first, and ensure the runtime uses that config.
- **`code-laravel-db` (not PQ ready / info)**: Laravel's PostgreSQL `sslmode` in `config/database.php`, cross-checked with the Dockerfile's installed PDO driver (`pdo_pgsql`/`pdo_mysql`) and the config `default` connection. `disable` is not PQ ready (plaintext); `prefer`/`allow` is not PQ ready because it allows a plaintext fallback and skips certificate/hostname verification; `require`/`verify-*` is info: TLS is required, and the negotiated group still depends on the runtime, so probe the real endpoint. **Fix**: set `DB_SSLMODE=verify-full`, run PostgreSQL 18+ and a client with OpenSSL 3.5+ with an ML-KEM group in `ssl_groups`, and verify with `pq-doctor probe postgres://…`.
- **`code-php-runtime` (info)**: the PHP/Laravel versions and outbound HTTP call sites (`Http::`, Guzzle, `curl_init`) whose TLS comes from PHP's OpenSSL. **Fix**: upgrade the PHP runtime/OpenSSL to 3.5+ (or rebuild the image), then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-node-runtime` (info)**: server-side Node/TypeScript version constraints and outbound HTTP call sites whose TLS comes from Node's OpenSSL; the row includes the first call site's file and line. Browser/frontend files (`resources/`, `public/`, `.tsx/.jsx`, React/Vue/Svelte, `window`/`document`) and build-tooling files (`*.config.*`, `scripts/`, `docs/`) are not counted as Node server runtime. **Fix**: upgrade to **Node 24.x LTS** (bundles OpenSSL 3.5+) or **Node 22.20+ LTS**, pin `engines.node` to `>=24.0.0` (or `>=22.20.0`) or `.nvmrc` to `24` (or `22.20`), rebuild container images on `node:24-*`, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-go-runtime` (info)**: the `go.mod` Go/toolchain version and outbound HTTP/gRPC/TLS call sites whose TLS comes from Go's `crypto/tls`. **Fix**: build and deploy with Go 1.24+ (X25519MLKEM768 is enabled by default), then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-java-runtime` (info)**: the `pom.xml`/Gradle Java version and outbound HTTP call sites (`java.net.http`, `HttpURLConnection`, RestTemplate, WebClient, OkHttp, Apache HttpClient, Feign) whose TLS comes from JSSE. **Fix**: upgrade the deployed JVM/JRE to JDK 25.0.5+ or 27+ (JEP 527) or a provider with ML-KEM, remove protocol/group pins, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-bash-tls` (not PQ ready)**: Bash passes curl `--tlsv1.x`/`--tls-max` below 1.3/`--curves` without ML-KEM, wget `--secure-protocol` below 1.3, `openssl s_client -tls1_x` below 1.3, or `GODEBUG=tlsmlkem=0`/`tlskyber=0`. **Fix**: remove the flags, upgrade curl/wget/OpenSSL to 3.5+, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-bash-runtime` (info)**: Bash scripts invoking external TLS clients (`curl`, `wget`, `openssl s_client`), excluding tooling scripts under `scripts/`, `tools/`, `docker/` and `ci/`. **Fix**: upgrade the linked OpenSSL/libcurl to 3.5+, attach to `pq-doctor scan`/`probe`.
- **`code-c-tls` (not PQ ready)**: C sets `CURLOPT_SSLVERSION` below 1.3, `CURLOPT_SSL_EC_CURVES` without `X25519MLKEM768`, `set_max_proto_version` below 1.3, `set1_groups`/`set1_curves` without ML-KEM, or `SSL_OP_NO_TLSv1_3`. **Fix**: remove the pin, link OpenSSL 3.5+ and libcurl, then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-c-runtime` (info)**: C outbound TLS call sites (`libcurl`, OpenSSL, GnuTLS, mbedTLS). **Fix**: upgrade the linked TLS library, remove pins, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-swift-tls` (not PQ ready)**: Swift sets `TLSMaximumSupportedProtocol`/`tlsMaximumSupportedProtocolVersion`/`maximumTLSVersion` below 1.3 or `sec_protocol_options_set_max_tls_protocol_version` below 1.3. **Fix**: remove the pin, use a current Apple OS or SwiftNIO/OpenSSL 3.5+ on Linux/server, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-swift-runtime` (info)**: Swift project version (`Package.swift`, `.swift-version`, `Podfile`) and outbound call sites (`URLSession`, Alamofire, Moya, Network.framework). **Fix**: use a current Apple OS or SwiftNIO/OpenSSL 3.5+, remove pins, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-kotlin-tls` (not PQ ready)**: Kotlin/JVM JSSE property pins, `SSLContext.getInstance`/`setProtocols` below 1.3, or OkHttp `tlsVersions` below 1.3. **Fix**: remove the pin, upgrade the deployed JVM/JRE to JDK 25.0.5+ or 27+ (JEP 527) or a provider with ML-KEM, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-kotlin-runtime` (info)**: Kotlin version from Gradle build files and outbound call sites (`java.net.http`, OkHttp, Retrofit, Ktor, RestTemplate, WebClient, Apache HttpClient, Feign). **Fix**: upgrade the deployed JVM/JRE to JDK 25.0.5+ or 27+, remove pins, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-objc-tls` (not PQ ready)**: Objective-C sets `TLSMaximumSupportedProtocol`, `sec_protocol_options_set_max_tls_protocol_version`, `SSLSetProtocolVersionMax`, or CFStream TLS level below 1.3. **Fix**: remove the pin and use a current Apple OS or bundled OpenSSL/BoringSSL/native-tls with ML-KEM, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-objc-runtime` (info)**: Objective-C outbound call sites (`NSURLSession`, `NSURLConnection`, AFNetworking). **Fix**: use a current Apple OS or bundled TLS library, remove pins, confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-terraform-tls` (not PQ ready)**: Terraform sets a legacy ELB `ssl_policy` without TLS 1.3, a classical TLS 1.3 `ssl_policy` without a `PQ` part, max protocol below 1.3, `ssl_protocols` without TLS 1.3, SSL group lists without `X25519MLKEM768`, or embedded curl/wget/openssl/`GODEBUG=tlsmlkem=0` pins. **Fix**: use a TLS 1.3/PQ ELB policy, remove embedded pins, verify with `pq-doctor cloud aws` or `pq-doctor probe`.
- **`code-terraform-runtime` (info)**: Terraform `.tf` files; Terraform's own provider/state traffic uses Go TLS, while configured resources follow their cloud service or workload TLS. **Fix**: verify deployed resources with `pq-doctor cloud aws` or `pq-doctor probe`.
- **`code-cloudformation-tls` (not PQ ready)**: CloudFormation template pins a legacy ELB `SslPolicy` without TLS 1.3, a classical TLS 1.3 policy without a `PQ` part, max protocol below 1.3, `ssl_protocols` without TLS 1.3, SSL group lists without `X25519MLKEM768`, or embedded curl/wget/openssl pins. **Fix**: use a TLS 1.3/PQ policy, deploy, verify with `pq-doctor cloud aws` or `pq-doctor probe`.
- **`code-cloudformation-runtime` (info)**: CloudFormation templates; TLS is enforced by each AWS resource policy or deployed workload. **Fix**: verify deployed resources with `pq-doctor cloud aws` or `pq-doctor probe`.
- **`code-deploy-tls` (not PQ ready)**: Dockerfile/Compose/Kubernetes/Helm/nginx/Apache/HAProxy config pins TLS below 1.3 or groups without ML-KEM via `NODE_OPTIONS`/`GODEBUG`/`JAVA_TOOL_OPTIONS`, `ssl_protocols`/`ssl-protocols`/`ssl_groups`/`ssl-ecdh-curve`/`maxProtocolVersion`, Apache `SSLProtocol`/`SSLOpenSSLConfCmd Curves`, HAProxy `ssl-max-ver`/`force-tlsv12`, legacy `ssl_policy`, or curl/wget/openssl flags. **Fix**: remove the env/command/config pin, rebuild images on OpenSSL 3.5+/current runtimes, redeploy, and confirm with `pq-doctor code` plus `docker`/`k8s`/`probe`.
- **`code-deploy-runtime` (info / not PQ ready)**: active Dockerfile `FROM` stages and Compose service images; final runtime stages and services are assessed from their tags (PHP/Debian/Ubuntu/Node/PostgreSQL), with build stages listed separately and legacy Sail/`scripts/`/`docs/` Dockerfiles ignored. Known old bases (`php:8.3-fpm-bookworm`, Ubuntu 24.04, PostgreSQL <18) are `not PQ ready` (inferred); OpenSSL 3.5+ bases (`trixie`, Ubuntu 26.04) are `pq` (inferred); unpinned tags such as `php:8.3-fpm` are `info` with the current default and a pin/verify instruction. With `--online`, images that match a measured Post-Quantum Index product and version line use the index verdict, key exchange, test date and evidence URL instead of the local tag rule (still inferred for the tag). **Fix**: pin/upgrade the base image and verify with `pq-doctor image` / `scan` / `probe`.
- **`code-python-runtime` (info)**: the `requires-python`/`.python-version` constraint and outbound HTTP call sites (`requests`, `httpx`, `urllib`, `aiohttp`, `pycurl`) whose TLS comes from Python's `ssl`/OpenSSL; tooling scripts under `scripts/`, `tools/`, `docker/` and `ci/` are excluded. **Fix**: upgrade the Python runtime's OpenSSL to 3.5+ (or rebuild the image), then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-ruby-runtime` (info)**: the Gemfile/`.ruby-version` version and outbound HTTP call sites (`Net::HTTP`, Faraday, HTTParty, RestClient, Excon) whose TLS comes from Ruby's OpenSSL. **Fix**: upgrade Ruby's OpenSSL to 3.5+ (or rebuild the image), then confirm with `pq-doctor scan` and `pq-doctor probe`.
- **`code-rust-runtime` (info)**: the Cargo `rust-version`/toolchain file and outbound HTTP call sites (`reqwest`, `hyper`, `ureq`, `surf`, `isahc`, `curl`) whose TLS comes from rustls/native-tls/OpenSSL. **Fix**: use rustls 0.23+ with aws-lc-rs/ML-KEM or OpenSSL 3.5+, remove pins, then confirm with `pq-doctor scan` and `pq-doctor probe`.

## Telephony

### Asterisk SIP signalling {#asterisk-sip}

Read from `pjsip.conf` (and its includes): whether there's a TLS transport, which methods it allows, and the TLS library Asterisk uses. Plain UDP/TCP SIP is not PQ because it isn't encrypted. **Fix**: a TLS transport on Asterisk built against OpenSSL 3.5+, and no `method=` below TLS 1.3.

### Asterisk media (SRTP) {#asterisk-media}

`media_encryption` on endpoints. **SDES** sends the media keys inside SIP, so the media is only as safe as every SIP-TLS hop. **DTLS-SRTP** has no PQ in common stacks yet. Neither is PQ today. The row explains which you have.

### FreeSWITCH SIP signalling {#freeswitch-sip}

Read from `vars.xml` and the SIP profiles: whether `tls` or `internal_ssl_enable` is on, and the allowed TLS versions. **Fix**: like Asterisk.

### FreeSWITCH media (SRTP) {#freeswitch-media}

Like Asterisk media.

### Kamailio SIP TLS {#kamailio-sip}

Read from `kamailio.cfg` and `tls.cfg`: whether the TLS module and listeners are enabled, and the minimum method. **Fix**: enable TLS with OpenSSL 3.5+, and set `method = TLSv1.3+`.
