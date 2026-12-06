# CLI reference

```
pq-doctor [OPTIONS] [COMMAND]
```

Start with `pq-doctor scan`. With no command, pq-doctor runs `scan`, so older scripts keep working.

By default pq-doctor contacts nothing beyond the machine it runs on and needs no root. `--online` and `--privileged` opt in to more; `--plan` shows what any command would read and contact. [Security, network and privileges](security.md) lists it all per command.

## Commands

| Command | What it does | Guide |
|---|---|---|
| `scan` | Audit this machine from the inside (the default when no command is given) | [Audit this machine](../guides/host-audit.md) |
| `probe <TARGETS>...` | Probe endpoints | [Probe endpoints](../guides/probing.md) |
| `docker [CONTAINERS]...` | Audit running containers from the host | [Docker](../guides/docker.md) |
| `k8s` | Discover and probe a Kubernetes cluster (run as a pod) | [Kubernetes](../guides/kubernetes.md) |
| `heal [--from <FILE>]` | Fix plan for this host, or for a saved `--json` report | [Fix what's red](../guides/heal.md) |
| `logs <FILES>...` | PQ share of real connections from access logs | [Measure real visitors](../guides/delivered-pq.md) |
| `pcap <FILES>...` | Per-connection verdicts from a packet capture, for any device | [Check any device from a packet capture](../guides/pcap.md) |
| `app <PACKAGES>...` | The TLS stacks a mobile app ships (APK, AAB, IPA, `.app`) and whether they can offer ML-KEM | [Check a mobile app](../guides/apps.md) |
| `completions <SHELL>` | Print a shell completion script: `bash`, `zsh`, `fish`, `powershell` or `elvish` | [Shell completions](../getting-started/installation.md#shell-completions-and-man-page) |
| `man` | Print the man page (roff) | [Man page](../getting-started/installation.md#shell-completions-and-man-page) |

## Options for every command

While a scan runs for more than a moment, a spinner on stderr shows what pq-doctor is checking and for how long. It appears only on a terminal (not in pipes, CI logs, or when `CI` is set), and it's erased before the results print, so `--json`, `--cbom`, `--format html` and redirected output are unchanged.

| Option | Default | Effect |
|---|---|---|
| `--format <FORMAT>` | table | `table` (aligned rows for a terminal), `json` ([JSON](json.md)) or `html` (a self-contained [HTML report](../guides/html-report.md)) |
| `-o, --output <FILE>` | stdout | Write the output to this file instead of stdout (any format, also `--cbom`). Created with mode 0600 on unix (an existing file is truncated and tightened to 0600). Prints `Wrote <FILE>` on stderr. |
| `--json` | off | Same as `--format json` |
| `--brief` | off | Hide the detail column |
| `--strict` | off | Exit 2 if any row is not PQ |
| `--fix` | off | Print a fix plan after the table |
| `--cbom` | off | Print a CycloneDX 1.6 CBOM instead of a table ([CBOM](cbom.md)) |
| `-v`, `--verbose` | off | Expand summary rows: one line per installed runtime version, running container, listening service, captured connection or file in an app package |
| `--style <LAYOUT>` | plain | `plain` (aligned rows) or `boxed` (a bordered table) |
| `--color <WHEN>` | auto | `auto` (color only on a terminal, never when `NO_COLOR` is set), `always` or `never` |
| `--timeout <S>` | 5 | Per-connection timeout in seconds |
| `--online` | off | Allow outbound checks: one HTTPS request per runtime to `pq.cloudflareresearch.com:443`, a TLS handshake with gh's API hosts, and (for `docker`) pulling the image and testing outbound rows inside containers. Without it nothing leaves the machine and outbound rows are inferred from library versions. `--offline` is still accepted and does nothing |
| `--privileged` | off | Opt in to root-only reads (nginx and Apache config, telephony configs, other users' processes). Run as root, or on Linux with `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`; reads that still fail are reported in the closing line. Running as root opts in too |
| `--plan` | off | Dry run: print what the command would read, run and connect to (local ports; outbound host, port and protocol) and the privileges it needs, then exit 0 without doing it. With `--json`, as JSON |
| `-h, --help` | | Help |
| `-V, --version` | | Version |

## Host audit and `heal` options

| Option | Default | Effect |
|---|---|---|
| `--ssh-port <PORT>` | 22 | Local SSH port |
| `--https-port <PORT>` | 443 | Local HTTPS port |
| `--domain <NAME>` | | Also check this host's public name from the outside (HTTPS, SSH) and compare with the inside view (repeatable) |
| `--config-root <DIR>` | `/` | Read Asterisk, FreeSWITCH and Kamailio configs under this directory |

## `probe`

| Option | Effect |
|---|---|
| `<TARGETS>...` | `host[:port]`, `https://`, `tls://`, `ssh://`, `postgres://`, `mysql://`, `mssql://`, `oracle://`, `cockroach://`, `yugabyte://`, `nats://`, `kafka://`, `amqps://`, `mqtts://`, `etcd://`, `consul://`, `vault://`, `smtp://`, `sips://`, `wss://`, `turns://`, `rdp://`, `redis://`, `mongodb://`, `qdrant://` and more (see the probing guide) |
| `-f, --file <FILE>` | Read more targets from a file: one per line, `#` comments (repeatable) |
| `--sni <NAME>` | SNI to send instead of the target host |

## `k8s`

| Option | Default | Effect |
|---|---|---|
| `-n, --namespace <NS>` | all | Only these namespaces (repeatable) |
| `--exclude-namespace <NS>` | none | Skip these (repeatable) |
| `--all-ports` | off | Try TLS on every TCP port |
| `--no-ingresses` | off | Services only |
| `--parallel <N>` | 16 | Concurrent probes |
| `--services-json <FILE>` | | Use `kubectl get svc -A -o json` output instead of the API |
| `--ingresses-json <FILE>` | | Use `kubectl get ingress -A -o json` output instead of the API |

## `docker`

| Option | Default | Effect |
|---|---|---|
| `[CONTAINERS]...` | all running | Names or IDs to audit |
| `--image <REF>` | `ghcr.io/fakiolinho/pq-doctor:<version>` | Image to take the static Linux binary from |
| `--binary <PATH>` | | Use this static Linux binary instead |

## `heal`

| Option | Effect |
|---|---|
| `--from <FILE>` | Heal a report saved with `--json` instead of auditing this host |

## `logs`

| Option | Effect |
|---|---|
| `<FILES>...` | Access logs whose lines include the group (nginx `$ssl_curve`) |

## `pcap`

| Option | Effect |
|---|---|
| `<FILES>...` | Capture files: `.pcap` or `.pcapng` from tcpdump, Wireshark, dumpcap or tshark. Several files are read as one capture. |
| `--probe` | For connections that started before the capture and have no handshake to judge, contact their servers (named from DNS answers or other connections' SNI) and do the same TLS handshakes as `probe`, to report what the server accepts. Off by default: without it, `pcap` sends nothing. Needs `--online`; without it `--probe` stops with an error. |

Reads TLS ClientHello/ServerHello and SSH KEXINIT messages over TCP (IPv4 and IPv6; Ethernet, Linux cooked, raw IP and loopback link types) and gives a verdict per connection, plus the ClientHello/ServerHello in QUIC v1 and v2 Initial packets on UDP/443 (decrypted with the keys anyone can derive from the client's connection ID), grouped into one row per server, with a summary of who to fix on top (`summary` in `--json`). DNS answers in the capture (UDP and TCP port 53) name servers; macOS pktap captures (pcapng) add the process behind each connection. QUIC connections are counted but not analysed yet. Without `--probe` it reads the file only and sends nothing.

## `app`

| Option | Effect |
|---|---|
| `<PACKAGES>...` | App packages: `.apk`, `.aab`, `.ipa`, or an `.app` directory (iOS or macOS). Each is read on its own. |

Reads the manifest or `Info.plist`, native libraries, dex files and framework binaries, and gives one row per TLS stack (Flutter, Cronet, OkHttp and the platform TLS, Conscrypt, bundled OpenSSL, Go, the Apple system TLS against the minimum OS) plus App Transport Security, cleartext and network security config rows. Reads the package locally, extracts and runs nothing, and sends nothing.

## `completions` and `man`

| Command | Prints |
|---|---|
| `completions bash` | bash completion script (bash-completion) |
| `completions zsh` | zsh completion function (`_pq-doctor`) |
| `completions fish` | fish completions |
| `completions powershell` | PowerShell `Register-ArgumentCompleter` script |
| `completions elvish` | elvish completions |
| `man` | One man page (section 1) for the whole CLI: the global options, then each command with its own synopsis and options, exit status and environment |

Both are generated from the same definition as `--help`, so they always match the binary. The release archives, `.deb`/`.rpm` packages, Homebrew and `install.sh` already install them; see [Shell completions and man page](../getting-started/installation.md#shell-completions-and-man-page) for manual setup.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Success (and, with `--strict`, nothing is not PQ) |
| 1 | pq-doctor failed: bad arguments, unreadable input, no Kubernetes credentials |
| 2 | `--strict` and at least one row is not PQ (for `logs`: at least one classical connection) |
