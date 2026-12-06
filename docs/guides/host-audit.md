# Audit a server

```bash
sudo pq-doctor scan
```

The host audit checks every layer it can find on the machine it runs on. Rows only appear for things that exist: no PostgreSQL row on a box without PostgreSQL.

## The rows

| Row | Appears when | What it tests |
|---|---|---|
| **System crypto policy** | RHEL family (Rocky, Alma, CentOS, RHEL, Oracle, Fedora) | Whether the policy's OpenSSL group list includes ML-KEM. **EL9 ships OpenSSL 3.5 with a DEFAULT policy that drops it.** |
| **System OpenSSL** | `openssl` is installed | Tested: asks it to use `X25519MLKEM768` (offline), so LibreSSL, BoringSSL and patched builds get a definite answer |
| **Homebrew OpenSSL** | Homebrew's `openssl` is installed | Same test |
| **HTTPS on this box (:443)** | Something listens on 443 | Two real handshakes to `127.0.0.1:443` |
| **nginx config** | `nginx` is installed | The OpenSSL nginx runs with, and any `ssl_ecdh_curve` that pins classical groups (needs root) |
| **Apache config** | Apache is installed (`apachectl`, `apache2` or `httpd`) or its config exists | The OpenSSL mod_ssl links, and any `SSLOpenSSLConfCmd Curves`/`Groups` that pins classical groups or `SSLProtocol` that leaves out TLS 1.3 |
| **SSH server (:22)** | Something listens on 22 | The key exchanges the server offers (from its KEXINIT) |
| **SSH client (outbound)** | `ssh` is installed | `ssh -V`: 9.0+ offers sntrup761, 9.9+ offers ML-KEM |
| **curl / HTTPie / wget / PHP / Ruby / Node.js / Python outbound**, **Homebrew**, **git over HTTPS**, **nvm downloads** | The runtime is installed | A real HTTPS request, reading back the group the server saw |
| **Java (JSSE)** | `java` is installed | Version: JDK 27+ *(inferred)* |
| **cloudflared tunnel** | `cloudflared` is installed | Version |
| **Tailscale** | `tailscale` is installed | Always partial: the WireGuard data plane isn't PQ yet |
| **PostgreSQL (:5432)** | Port 5432 is open | SSLRequest, then handshakes |
| **MySQL/MariaDB (:3306)** | Port 3306 is open | SSLRequest, then handshakes |
| **SQL Server (:1433)** | Port 1433 is open | TDS 8.0 strict, else TLS inside TDS 7.x PRELOGIN |
| **Oracle TCPS (:2484)**, **Kafka SSL (:9093)**, **RabbitMQ AMQPS (:5671)**, **etcd (:2379)**, **Vault (:8200)** | The port is open | TLS handshakes, or plaintext |
| **CockroachDB (:26257)** | Port 26257 is open | SSLRequest, then handshakes |
| **NATS (:4222)** | Port 4222 is open | INFO, then handshakes |
| **Redis (:6379 / :6380)** | Port open | TLS handshake, or reported as plaintext |
| **SMTP STARTTLS (:25 / :587)** | Port open | EHLO, STARTTLS, handshakes |
| **Asterisk / FreeSWITCH / Kamailio** | Their configs exist | See [Telephony](telephony.md) |
| **Listening services** | Any process listens on a TCP port | The TLS stack in each listening process's binary: the Go release it was built with, its JDK, the OpenSSL it loads or embeds, rustls and its provider. One `-v` line per process; a service that's clearly not PQ and listens beyond loopback also gets its own row, like `traefik :443 (Go)`. See [Listening services](../reference/findings.md#services). |

### On Windows

| Row | What it checks |
|---|---|
| **Windows Schannel** | Windows' own TLS (used by IIS, RDP, .NET, PowerShell and `curl.exe`). Reads the active group list (`Get-TlsEccCurve`) and the build. Schannel supports `X25519_MLKEM768` from Windows 11 24H2/25H2 build 26100.8514 (KB5089573) and Windows Server 2025 (KB5099536), but **leaves it disabled by default**. |
| **PowerShell outbound (Schannel)** | A real request through `Invoke-WebRequest`, reading back the group negotiated |
| **IIS** | When IIS is installed: it inherits the Schannel verdict; the live HTTPS row checks what it actually negotiates |
| **RDP (:3389)** | When Remote Desktop listens: RDP's own negotiation, then a TLS handshake. Probe any server with `pq-doctor probe rdp://host`. |

The fix plan uses `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`. **Watch out for Group Policy:** if the "ECC Curve Order" policy is set (common on managed machines and cloud images, including GitHub's Windows runners), it silently overrides `Enable-TlsEccCurve`. pq-doctor detects the policy and tells you to change it instead. Setting the policy list with `x25519_mlkem768` first takes effect for new connections without a reboot; CI checks exactly this on a Windows Server 2025 runner.

### On a developer machine

These rows appear when the software is there, on macOS and Linux alike:

| Row | What it checks |
|---|---|
| **Node.js / Python / Ruby / PHP / Java versions installed** | *Every* installed version, not just the one on PATH: nvm, fnm, volta, pyenv, uv, rbenv, rvm, asdf, SDKMAN!, Homebrew, Herd and installed JDKs. Shows how many are PQ and lists the classical ones. Add `-v` for one line per version. |
| **`<tool>` (Go CLI)** | `gh`, `kubectl`, `docker`, `helm`, `terraform`, `hugo`, `minikube` and ~30 more. Reads the Go version embedded in the binary: Go 1.24+ means PQ by default. `gh` is also tested against the hosts it's logged in to, since the server has to accept PQ too. `GODEBUG=tlsmlkem=0` turns them all red. |
| **Browsers** | Chrome, Firefox, Brave, Edge, ...: their version against the first release with PQ by default. Safari: the macOS version, since it uses the system TLS |
| **macOS system TLS** | macOS 26+: URLSession and Network.framework offer X25519MLKEM768 |
| **VPN apps** | WARP, WireGuard, OpenVPN Connect, AnyConnect, FortiClient, Nord, Proton, Mullvad |
| **SSH keys (~/.ssh)** | Key types and sizes (authentication: classical everywhere for now); `-v` lists each key with type, size and comment |
| **Docker containers** | A pointer to `pq-doctor docker` when containers are running. Add `-v` for one line per container. |

Add `-v` to see what's behind a summary row. Each version gets its own verdict, TLS library, version manager and path, newest first, and the one first on your `PATH` is marked:

```
$ pq-doctor scan -v
  ~ Node.js versions installed  partial       3 of 12 installed versions PQ
      └ 22.23.5                 post-quantum  OpenSSL 3.5.9 · nvm · ~/.nvm/versions/node/v22.23.5/bin/node
      └ 22.13.0                 not PQ        OpenSSL 3.0.15 · nvm · ~/.nvm/versions/node/v22.13.0/bin/node
      ...
  x Ruby versions installed     not PQ        0 of 2 installed versions PQ
      └ 2.7.5                   not PQ        OpenSSL 1.1.1 · rbenv · ~/.rbenv/versions/2.7.5/bin/ruby
      └ 2.6.10                  not PQ        LibreSSL 3.3.6 · system · /usr/bin/ruby · first on PATH
  i Docker containers           info          2 running, each with its own TLS library: ...
      └ web                                   image nginx:1.27 · Up 2 hours
      └ cache                                 image redis:7-alpine · Up 5 days
```

The same items are always in `--json`, under `items`.

## Options

| Flag | Default | Effect |
|---|---|---|
| `--offline` | off | No outbound requests. Outbound rows are inferred from library versions instead. |
| `--ssh-port <port>` | 22 | Probe sshd on another port |
| `--https-port <port>` | 443 | Probe HTTPS on another port |
| `--fix` | off | Print the [fix plan](heal.md) after the table |
| `--json` | off | [JSON output](../reference/json.md), with a `fix` for every row that needs one |
| `--strict` | off | Exit 2 if any row is not PQ |
| `--brief` | off | Hide the detail column |
| `-v`, `--verbose` | off | Expand summary rows: one line per installed version, per running container and per listening service |

## Why root?

Two rows need it: **nginx config** reads the full configuration with `nginx -T`, which usually needs root to read included files and keys, and **Apache config** may hit included files only root can read. Without root those rows say the config isn't readable, and everything else works the same.

**Listening services** needs root on Linux to see other users' processes (`/proc/<pid>/fd` and the binary behind `/proc/<pid>/exe`): without it the row says how many listening ports it couldn't attribute. On macOS, `lsof` only lists your own processes unless you use `sudo`.

## Outbound requests

The outbound rows are the strongest evidence pq-doctor has: they show what your app's runtime *actually* negotiates, including any crypto policy and the exact library it loads. Each runtime makes one HTTPS GET to `https://pq.cloudflareresearch.com/cdn-cgi/trace`, which echoes `kex=<group>`. If `gh` is installed, pq-doctor also does a TLS handshake (no HTTP request, no credentials) with the hosts gh is logged in to. Nothing else is sent. If your servers mustn't contact third parties, use `--offline`.

## Inside and outside

A host audit is the **inside** view: what this machine's software negotiates, including outbound calls and local services. Add `--domain` to check the **outside** view in the same run. pq-doctor connects to that public name the way clients do (DNS, CDN, load balancer, proxy) for HTTPS and SSH, and compares the two:

```bash
sudo pq-doctor scan --domain shop.example.com --domain api.example.com
```

```
  + HTTPS on this box (:443)           post-quantum  TLS 1.3, negotiates X25519MLKEM768; cert EC P-256 (classical)
  x outside https://shop.example.com   not PQ        TLS 1.3, classical only: X25519; cert RSA-2048 (classical)
  + outside ssh://shop.example.com     post-quantum  not reachable from outside (closed or firewalled)
  x HTTPS: inside vs outside           not PQ        inside negotiates X25519MLKEM768, outside gets X25519: something
                                                     in front (CDN, load balancer, TLS proxy) terminates HTTPS classically
```

SSH that isn't reachable from the internet counts as good. You can also check from any other machine with `probe`:

```bash
pq-doctor probe your-domain.com ssh://your-domain.com postgres://db.your-domain.com
```

They can differ, and the difference is a finding:

- **Behind a CDN or load balancer:** outside shows the edge (Cloudflare, an AWS ALB), inside shows your origin. Both legs need PQ.
- **A firewall or proxy in between:** a TLS-inspecting proxy re-terminates connections, often with classical groups.
- **Several servers behind one name:** probing from outside can land on a different backend each time.

## Run it inside your images

Your containers carry their own OpenSSL, PHP or Node. The release binary is static, so you can drop it into any image:

```bash
docker run --rm -v "$PWD/pq-doctor:/pq-doctor:ro" your-app:latest /pq-doctor --brief --fix
```

## Checking many servers

The binary is a single static file, so any fleet tool can run it. With `--json` you can collect the results:

```bash
for h in web1 web2 db1; do ssh "$h" 'sudo pq-doctor scan --json' > "pq-$h.json"; done
```

Then `pq-doctor heal --from pq-web1.json` prints the plan for any of them.
