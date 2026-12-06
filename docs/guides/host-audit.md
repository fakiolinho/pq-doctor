# Audit this machine

```bash
sudo pq-doctor scan
```

`scan` checks every layer it can find on the machine it runs on: its TLS libraries, the servers listening on it, SSH, the runtimes that make outbound calls, local databases and brokers, and (on a workstation) every installed runtime version and developer tool. Rows only appear for things that exist: no PostgreSQL row on a box without PostgreSQL. Plain `pq-doctor` with no command runs the same audit.

It works the same way on Linux, macOS and Windows; what it finds differs. The platform pages cover what's specific to each:

| You're on | Read |
|---|---|
| A Linux server or VM | [Linux servers](../platforms/linux.md): distros, crypto policies, root, fleets |
| A Mac, or any developer laptop | [macOS and developer laptops](../platforms/macos.md): every installed runtime version, Go CLIs, browsers, VPNs, SSH keys |
| Windows or Windows Server | [Windows](../platforms/windows.md): Schannel, IIS, RDP, PowerShell |
| Containers or a cluster | [Containers and Kubernetes](../platforms/containers/index.md) |
| A phone, a TV, an app | [Mobile apps and devices](../platforms/mobile/index.md): pq-doctor can't run there, so it reads the app package or a capture |

## How it works

1. **Find what's there.** pq-doctor looks for installed software (`openssl`, `nginx`, `ssh`, `php`, ...) and open local ports (443, 22, 5432, ...). Nothing it doesn't find gets a row.
2. **Test it for real where it can.** Local servers get real TLS or SSH handshakes on `127.0.0.1`. Each runtime makes one real HTTPS request and reads back the group it negotiated (see [Outbound requests](#outbound-requests)). Configs are read for lines that pin classical groups.
3. **Fall back to versions where it can't**, and say so: those rows are marked *inferred*.
4. **Print one row per layer**, a summary line, and the next step. `--fix` (or `pq-doctor heal`) turns every red row into a [fix plan](heal.md) for this OS.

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

Platform-specific rows are on their own pages: the **System crypto policy** on the RHEL family ([Linux servers](../platforms/linux.md)), **Windows Schannel**, **PowerShell outbound**, **IIS** and **RDP** ([Windows](../platforms/windows.md)), and the workstation rows: installed runtime versions, Go CLIs, browsers, macOS system TLS, VPN apps, SSH keys and Docker containers ([macOS and developer laptops](../platforms/macos.md)).

## Summary rows and `-v`

Some rows stand for many things: every installed Node.js version, every running container, every listening process. Add `-v` to see what's behind them. Each version gets its own verdict, TLS library, version manager and path, newest first, and the one first on your `PATH` is marked:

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
| `--domain <name>` | | Also check this host's public name from the outside and compare ([Inside and outside](#inside-and-outside)). Repeatable. |
| `--ssh-port <port>` | 22 | Probe sshd on another port |
| `--https-port <port>` | 443 | Probe HTTPS on another port |
| `--config-root <dir>` | `/` | Read Asterisk, FreeSWITCH and Kamailio configs under this directory (e.g. a mounted image or a config backup) |
| `--timeout <s>` | 5 | Per-connection timeout |
| `--fix` | off | Print the [fix plan](heal.md) after the table |
| `--json` | off | [JSON output](../reference/json.md), with a `fix` for every row that needs one |
| `--strict` | off | Exit 2 if any row is not PQ |
| `--brief` | off | Hide the detail column |
| `-v`, `--verbose` | off | Expand summary rows: one line per installed version, per running container and per listening service |

The [CLI reference](../reference/cli.md) lists the options every command takes (`--cbom`, `--style`, `--color`).

## Why root?

Root lets pq-doctor read what only root can: the full nginx configuration (`nginx -T` reads included files and keys), Apache files only root can read, and other users' listening processes. Without it those rows say what they couldn't see, and everything else works the same.

On a laptop you rarely need it: [macOS and developer laptops](../platforms/macos.md#do-i-need-sudo). On a server, use `sudo`: [Linux servers](../platforms/linux.md#why-root).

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

## Next

- Audit containers from the host, or run the audit inside an image in CI: [Docker](docker.md)
- Run it on many servers and collect the JSON: [Linux servers](../platforms/linux.md#checking-many-servers)
- Keep it from slipping back: [CI and monitoring](ci.md)
