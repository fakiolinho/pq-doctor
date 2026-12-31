# Audit this machine

```bash
pq-doctor scan
```

`scan` checks every layer it can find on the machine it runs on: its TLS libraries, the servers listening on it, SSH, the runtimes that make outbound calls, local databases and brokers, and (on a workstation) every installed runtime version and developer tool. Rows only appear for things that exist: no PostgreSQL row on a box without PostgreSQL. Plain `pq-doctor` with no command runs the same audit. It needs no root, and by default nothing leaves the machine: see [Security, network and privileges](../reference/security.md).

To see what your own installed runtimes actually negotiate outbound, run one documented command:

```bash
pq-doctor scan --online
```

It makes one real HTTPS request per runtime to the trace endpoint and reports the negotiated key exchange, without changing system configuration.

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
2. **Test it for real where it can.** Local servers get real TLS or SSH handshakes on `127.0.0.1`. With `--online`, each runtime makes one real HTTPS request and reads back the group it negotiated (see [Outbound requests](#outbound-requests)); by default nothing leaves the machine. Configs are read for lines that pin classical groups.
3. **Fall back to versions where it can't**, and say so: those rows are marked *inferred*.
4. **Print one row per layer**, a summary line, and the next step. `--fix` (or `pq-doctor heal`) turns every red row into a [fix plan](heal.md) for this OS.

## The rows

| Row | Appears when | What it tests |
|---|---|---|
| **System crypto policy** | RHEL family (Rocky, Alma, CentOS, RHEL, Oracle, Fedora) | Whether the policy's OpenSSL group list includes ML-KEM. **EL9 ships OpenSSL 3.5 with a DEFAULT policy that drops it.** |
| **System OpenSSL** | `openssl` is installed | Tested (asks it to use `X25519MLKEM768`), plus its `openssl.cnf`/`OPENSSL_CONF` `Groups`/`MaxProtocol` and includes |
| **Homebrew OpenSSL** | Homebrew's `openssl` is installed | Same test and config check |
| **HTTPS on this box (:443)** | Something listens on 443 | Two real handshakes to `127.0.0.1:443` |
| **nginx config** | `nginx` is installed | The OpenSSL nginx runs with, and any `ssl_ecdh_curve` that pins classical groups (needs root) |
| **Apache config** | Apache is installed (`apachectl`, `apache2` or `httpd`) or its config exists | The OpenSSL mod_ssl links, and any `SSLOpenSSLConfCmd Curves`/`Groups` that pins classical groups or `SSLProtocol` that leaves out TLS 1.3 |
| **SSH server (:22)** | Something listens on 22 | The key exchanges the server offers (from its KEXINIT) |
| **SSH client (outbound)** | `ssh` is installed | `ssh -V`: client prefers sntrup761 from 9.0; servers offer it from 8.9; ML-KEM from 9.9 |
| **curl / HTTPie / wget / PHP / Ruby / Node.js / npm / Yarn / pnpm / Bun / Deno / Python outbound**, **Homebrew**, **git over HTTPS**, **nvm downloads** | The runtime is installed | A real HTTPS request, reading back the group the server saw; Node-based package managers use Node.js TLS, Bun and Deno report their own style (offline unknown until `--online`) |
| **Java runtimes installed** | A JDK or bundled `jre`/`jbr` exists | Each runtime's version, `jdk.tls.namedGroups`, disabled algorithms/protocol pins, and a third-party provider ahead of SunJSSE; for a running JVM its command line, `@argfiles` and JVM environment variables; JDK 25.0.5+ or 27+ *(inferred; JDK 26 not ready)* |
| **cloudflared tunnel** | `cloudflared` is installed | Version |
| **Tailscale** | `tailscale` is installed | Always partly ready: the WireGuard data plane isn't PQ yet |
| **strongSwan**, **Libreswan** | `swanctl` or `ipsec` is installed | Version (strongSwan 6.0+, Libreswan 5.4+ have ML-KEM) and each connection's IKE proposals; root-only configs need sudo ([VPNs](vpn.md)) |
| **WireGuard** | `wg` is installed or `/etc/wireguard` exists | Always not PQ (Curve25519); how many peers set a PresharedKey, and whether Rosenpass is installed |
| **PostgreSQL (:5432)** | Port 5432 is open | SSLRequest, then handshakes |
| **MySQL/MariaDB (:3306)** | Port 3306 is open | SSLRequest, then handshakes |
| **SQL Server (:1433)** | Port 1433 is open | TDS 8.0 strict, else TLS inside TDS 7.x PRELOGIN |
| **Oracle TCPS (:2484)**, **Kafka SSL (:9093)**, **RabbitMQ AMQPS (:5671)**, **etcd (:2379)**, **Vault (:8200)** | The port is open | TLS handshakes, or plaintext |
| **CockroachDB (:26257)** | Port 26257 is open | SSLRequest, then handshakes |
| **NATS (:4222)** | Port 4222 is open | INFO, then handshakes |
| **Redis (:6379 / :6380)** | Port open | TLS handshake, or reported as plaintext |
| **SMTP STARTTLS (:25 / :587)** | Port open | EHLO, STARTTLS, handshakes |
| **Asterisk / FreeSWITCH / Kamailio** | Their configs exist | See [Telephony](telephony.md) |
| **Listening services** | Any process listens on a TCP port | The TLS stack in each listening process's binary: the Go release it was built with, its JDK, the OpenSSL it loads or embeds, rustls and its provider. One `-v` line per process; a service that's clearly not PQ ready and listens beyond loopback also gets its own row, like `traefik :443 (Go)`. See [Listening services](../reference/findings.md#services). |

Platform-specific rows are on their own pages: the **System crypto policy** on the RHEL family ([Linux servers](../platforms/linux.md)), **Windows Schannel**, **PowerShell outbound**, **IIS** and **RDP** ([Windows](../platforms/windows.md)), and the workstation rows: installed runtime versions, Go CLIs, browsers, macOS system TLS, VPN apps, SSH keys and Docker containers ([macOS and developer laptops](../platforms/macos.md)).

## Summary rows and `-v`

Some rows stand for many things: every installed Node.js version, every running container, every listening process. Add `-v` to see what's behind them. Each version gets its own verdict, TLS library, version manager and path, newest first, and the one first on your `PATH` is marked:

```
$ pq-doctor scan -v
  ~ Node.js versions installed  partly ready  3 of 12 installed versions PQ
      └ 22.23.5                 PQ ready      OpenSSL 3.5.9 · nvm · ~/.nvm/versions/node/v22.23.5/bin/node
      └ 22.13.0                 not PQ ready  OpenSSL 3.0.15 · nvm · ~/.nvm/versions/node/v22.13.0/bin/node
      ...
  x Ruby versions installed     not PQ ready  0 of 2 installed versions PQ
      └ 2.7.5                   not PQ ready  OpenSSL 1.1.1 · rbenv · ~/.rbenv/versions/2.7.5/bin/ruby
      └ 2.6.10                  not PQ ready  LibreSSL 3.3.6 · system · /usr/bin/ruby · first on PATH
  i Docker containers           info          2 running, each with its own TLS library: ...
      └ web                                   image nginx:1.27 · Up 2 hours
      └ cache                                 image redis:7-alpine · Up 5 days
```

The same items are always in `--json`, under `items`.

## Reading the table

The table opens with a **verdict**: the coverage ("17 of 31 judged rows PQ ready (54%)": judged rows are pq, partial and not_pq, unknown and info rows are left out and reported separately, partly ready not yet counted; see [Coverage](../concepts/how-it-works.md#coverage)), how many rows need action (not PQ ready or partly ready), how many pq-doctor couldn't tell, and the rows to fix first. Servers come before clients in that list: the box's own TLS and servers, then databases and services, then `--domain` rows, then outbound clients and developer tools.

The rows are grouped into sections, and inside each one the red rows come first, then partly ready and unknown, then PQ ready, then info:

| Section | Rows |
|---|---|
| **This machine** | System crypto policy, System and Homebrew OpenSSL, HTTPS on this box, nginx and Apache config, SSH server, RDP, Windows Schannel and IIS, Asterisk / FreeSWITCH / Kamailio |
| **Outbound** | curl, HTTPie, wget, PHP, Node.js, npm, Yarn, pnpm, Bun, Deno, Python, Ruby, Java, PowerShell outbound, Homebrew, git over HTTPS, nvm downloads, SSH client |
| **Databases and services** | PostgreSQL, MySQL/MariaDB, SQL Server, Oracle TCPS, CockroachDB, Kafka, RabbitMQ, NATS, etcd, Vault, Redis, SMTP, Listening services and the service rows it adds |
| **Developer tools** | Versions installed, Go CLIs, browsers, macOS system TLS, VPN apps, cloudflared, Tailscale, SSH keys, Docker containers |
| **Outside** | `--domain` rows and their inside-vs-outside comparison |

`--json` has the same grouping in each finding's `section` field. `--brief` keeps the plain list in scan order, without the verdict.

A `*` after the status (`PQ ready*`) means the verdict is **inferred** from a version number (a Go release, a library version) rather than seen in a handshake or tested; the detail says "(inferred)" too. Rows without it were tested or negotiated.

### Local only

A service that listens **only on loopback** (`127.0.0.1`, `::1`) can't carry traffic off the machine, so it isn't counted as PQ ready or not:

- In **Listening services**, a process bound only to loopback is `info`, and its line starts with "local only (loopback), not a verdict:", followed by what pq-doctor found in its binary. The summary counts them as "local only". It doesn't get a row of its own, and it doesn't fail `--strict`.
- The probed rows for **Kafka, RabbitMQ, NATS, etcd and Vault** become `info` the same way when nothing listens on their port beyond loopback. The detail keeps what the handshake showed and the verdict it would have had ("seen: not PQ ready").
- The box's **main services** keep their verdict even when they listen on loopback only: HTTPS on this box, SSH server, RDP, PostgreSQL, MySQL/MariaDB, SQL Server, Oracle, CockroachDB, Redis and SMTP. They're what the machine is for, and loopback today is one config line from the network tomorrow. Their detail says "listens on loopback only".

Anything that also listens on another address keeps its verdict. When pq-doctor can't see who listens on a port (another user's process on macOS without `sudo`), the row is left as it is.

## Options

| Flag | Default | Effect |
|---|---|---|
| `--online` | off | Test the outbound rows for real: one HTTPS request per runtime to `pq.cloudflareresearch.com`. Without it they're inferred from library versions. |
| `--plan` | off | Print what the scan would read and connect to, then exit without doing it |
| `--domain <name>` | | Also check this host's public name from the outside and compare ([Inside and outside](#inside-and-outside)). Repeatable. |
| `--ssh-port <port>` | 22 | Probe sshd on another port |
| `--https-port <port>` | 443 | Probe HTTPS on another port |
| `--config-root <dir>` | `/` | Read Asterisk, FreeSWITCH and Kamailio configs under this directory (e.g. a mounted image or a config backup) |
| `--timeout <s>` | 5 | Per-connection timeout |
| `--fix` | off | Print the [fix plan](heal.md) after the table |
| `--json` | off | [JSON output](../reference/json.md), with a `fix` for every row that needs one |
| `--strict` | off | Exit 2 if any judged row is not PQ ready, 3 if the scan found nothing to judge or a declared target could not be tested (unless `--allow-unreachable`; zero judged rows still exits 3). `--strict-partial` also fails partly ready rows |
| `--brief` | off | Hide the detail column |
| `-v`, `--verbose` | off | Expand summary rows: one line per installed version, per running container and per listening service |

The [CLI reference](../reference/cli.md) lists the options every command takes (`--style`, `--color`) and the rest of `scan`'s (`--cbom`). With no command, `pq-doctor` runs `scan` and takes these options.

## Root is optional

Run it as an ordinary user. A few reads are better with more privilege, and the scan ends with one line naming any it couldn't do:

- **nginx config** reads the full configuration with `nginx -T`, which usually needs root for included files and keys. **Apache config** and the telephony configs may include files only root can read. Without it, those rows say the config isn't readable as this user and are judged by the TLS library alone. On Linux, `CAP_DAC_READ_SEARCH` is enough.
- **Listening services** needs to see other users' processes on Linux (`/proc/<pid>/fd` and the binary behind `/proc/<pid>/exe`): without it the row says how many listening ports it couldn't attribute. On Linux, `CAP_SYS_PTRACE` is enough. On macOS, `lsof` only lists your own processes unless run as root.

To include them, run `sudo pq-doctor scan`, or run it with only those capabilities; [Security, network and privileges](../reference/security.md#granting-only-the-capabilities-linux) shows how. Handshake rows (HTTPS, SSH, databases) are the same either way; [What sudo adds, per service](../reference/security.md#what-sudo-adds-per-service) lists exactly what changes for nginx, Apache, the PBXs and Listening services. Platform notes: [macOS and developer laptops](../platforms/macos.md#do-i-need-sudo), [Linux servers](../platforms/linux.md#why-root).

## Outbound requests

The outbound rows are the strongest evidence pq-doctor has: they show what your app's runtime *actually* negotiates, including any crypto policy and the exact library it loads. They're off by default: without `--online`, nothing leaves the machine and the outbound rows are inferred from library versions. With `--online`, each runtime makes one HTTPS GET to `https://pq.cloudflareresearch.com/cdn-cgi/trace`, which echoes `kex=<group>`, and if `gh` is installed pq-doctor also does a TLS handshake (no HTTP request, no credentials) with the hosts gh is logged in to. Nothing else is sent. The egress rules to allow are in [Security, network and privileges](../reference/security.md#egress-allow-lists-for-the-opt-in-modes).

## Inside and outside

A host audit is the **inside** view: what this machine's software negotiates, including outbound calls and local services. Add `--domain` to check the **outside** view in the same run. pq-doctor connects to that public name the way clients do (DNS, CDN, load balancer, proxy) for HTTPS and SSH, and compares the two:

```bash
pq-doctor scan --domain shop.example.com --domain api.example.com
```

```
  + HTTPS on this box (:443)           PQ ready      TLS 1.3, negotiates X25519MLKEM768; cert EC P-256 (classical)
  x outside https://shop.example.com   not PQ ready  TLS 1.3, classical only: X25519; cert RSA-2048 (classical)
  + outside ssh://shop.example.com     PQ ready      not reachable from outside (closed or firewalled)
  x HTTPS: inside vs outside           not PQ ready  inside negotiates X25519MLKEM768, outside gets X25519: something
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
