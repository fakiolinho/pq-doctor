# Who it's for: pick your path

pq-doctor answers one question: **does this connection, or this layer, use post-quantum key exchange?** That's hybrid ML-KEM, which protects recorded traffic against "harvest now, decrypt later". Different people ask that question about different things. Find yourself below, run the commands in order, and read "What to expect" before you act on the results.

| You are | You want to know | Start with |
|---|---|---|
| [Running Linux servers](#servers) | Are my web server, SSH and databases post-quantum, and what do I change? | `pq-doctor scan`, then `pq-doctor heal` |
| [Running containers or Kubernetes](#platform) | Which images and services are classical, and how do I keep it that way? | `pq-doctor docker`, the Kubernetes CronJob, a CI gate |
| [Assessing endpoints](#assessor) | What do these hosts, databases and brokers negotiate from the outside? | `pq-doctor probe` |
| [Responsible for the migration](#lead) | Where are we, what's left, and can I show it? | An HTML report, coverage and a CBOM |
| [A developer on a laptop](#developer) | Are my tools and runtimes ready? | `pq-doctor scan` |
| [Responsible for devices, apps or the network](#devices) | Do phones, TVs, IoT devices and our mobile app negotiate PQ? | `pq-doctor pcap`, `pq-doctor app` |
| [Running telephony or voice AI](#telephony) | Are SIP signalling and media protected? | `pq-doctor scan`, `pq-doctor probe sips://` |
| [Working in a locked-down environment](#locked-down) | What will it touch, and can I prove it? | `pq-doctor scan --plan` |
| [Selling to or running National Security Systems](#cnsa2) | Does it meet CNSA 2.0 key establishment, not just "PQ"? | `pq-doctor probe --profile cnsa2 --strict` |

## What pq-doctor does, and what it doesn't

Read this first, whoever you are. It saves surprises later.

- **It checks key exchange.** That's the part that protects recorded traffic today. **Certificates and SSH host keys are reported on a separate classical-tier axis** (`--profile nist`), with their NIST status and change dates; they don't change the key-exchange verdict.
- **It reports what it measured, or says when it inferred.** Rows from a real handshake are measured. Rows judged from a library version are marked `*` (inferred). Without `--online`, outbound rows (curl, Python, Node and so on) are inferred.
- **It is read-only.** It never changes a config, never logs in to a database, and never reads application data. `heal` prints the commands; you run them.
- **It needs no root and no network by default.** Root, or two Linux capabilities, adds root-only configs and other users' processes, and the rows say when that would show more. `--online` adds real outbound tests. See [Security, network and privileges](../reference/security.md).
- **It is not a vulnerability scanner.** A classical key exchange isn't exploitable today. The risk is that traffic recorded now can be decrypted once large quantum computers exist. Treat the results as a migration plan, not an incident.
- **Most fixes are upgrades.** Post-quantum usually arrives with OpenSSL 3.5+, OpenSSH 10, Go 1.24+, or a newer OS or runtime. Expect "upgrade X" more often than "flip a setting".

---

## Running Linux servers { #servers }

**You run** nginx, Apache, SSH, PostgreSQL, MySQL, Redis, mail, or phone systems on Linux.

```bash
pq-doctor scan                      # every layer on this box: what it negotiates
pq-doctor heal                      # the fix plan: Do first, Then, Optional
sudo pq-doctor scan                 # optional: also reads root-only configs (nginx -T, Apache includes)
pq-doctor scan --format html -o report.html   # to share with your team
```

**What to expect**

- On distros with OpenSSL older than 3.5 (Ubuntu 24.04, Debian 12, RHEL 9 and many others), most rows are red. The fix is a newer OS or OpenSSL build, not a config line. `heal` says which.
- Without root, nginx and Apache rows are judged by their TLS library and the handshake. With `sudo`, pq-doctor also sees an `ssl_ecdh_curve` or `SSLOpenSSLConfCmd` line that pins classical groups.
- Services bound only to loopback are `info`, not red: nothing off the box reaches them.

**Next:** [Audit this machine](../guides/host-audit.md) · [Fix what's red](../guides/heal.md) · [Linux servers](../platforms/linux.md)

## Running containers or Kubernetes { #platform }

**You run** images, clusters and pipelines, and want to stop classical crypto from shipping.

```bash
pq-doctor docker                                   # every running container, audited from inside
pq-doctor scan --strict --min-coverage 80          # a CI gate: exit 2 if it fails
kubectl apply -f https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor.yaml   # pq-doctor k8s as a CronJob: every Service and Ingress, read-only
```

**What to expect**

- A container is only as post-quantum as the TLS library in its image. Alpine and distroless images built on OpenSSL 3.5+ usually pass, and older Debian or Ubuntu bases usually don't. The fix is a base image bump.
- `docker` needs the Docker CLI and daemon, and doesn't pull images unless you add `--online`.
- `pq-doctor k8s` runs inside the cluster with RBAC that can only list Services, Ingresses and Gateway API resources, then handshakes with them. It has no access to Secrets or Pods and no writes. From a laptop, feed it `kubectl get ... -o json` output instead.
- In CI, exit codes are: 0 ok, 1 error, 2 not PQ ready (or below `--min-coverage`), 3 nothing to judge.

**Next:** [Docker](../guides/docker.md) · [Kubernetes](../guides/kubernetes.md) · [CI and monitoring](../guides/ci.md)

## Assessing endpoints { #assessor }

**You are** a security engineer, consultant or SRE checking hosts you can reach: public sites, internal APIs, databases and brokers.

```bash
pq-doctor probe example.com ssh://git.example.com postgres://db.internal --fix
pq-doctor probe --file endpoints.txt --cbom > cbom.json   # a cryptographic inventory (CycloneDX)
pq-doctor logs /var/log/nginx/access.log           # what real visitors actually negotiated
```

**What to expect**

- `probe` does TLS or SSH handshakes only. It never authenticates and never sends application data.
- The verdict is about the server. Clients can still be classical. To see real clients, use `logs` (nginx `$ssl_curve`) or `pcap`.
- Services that may run without TLS (Redis, MongoDB, Kafka) are reported as "no TLS on this port" when that's the case. That's not PQ, and it's a bigger problem than PQ.

**Next:** [Probe endpoints](../guides/probing.md) · [Measure real visitors](../guides/delivered-pq.md) · [CBOM](../reference/cbom.md)

## Responsible for the migration { #lead }

**You are** a CISO, security lead, GRC or compliance owner who needs a plan and evidence, not a terminal.

```bash
pq-doctor scan --format html -o host.html          # a self-contained report: export to PDF, CSV or Markdown
pq-doctor probe --file endpoints.txt --format html -o endpoints.html
pq-doctor scan --json | jq .coverage               # "N of M judged rows PQ ready", for tracking over time
pq-doctor probe --file endpoints.txt --cbom > cbom.json   # an inventory for your crypto register
```

**What to expect**

- Coverage is a count, not a score: rows judged PQ ready out of rows with a verdict. "Fix first" in the report says which rows matter most. A high percentage can still hide one exposed classical endpoint, so read the red rows.
- pq-doctor is evidence for your plan, not a certification. It says what was negotiated when it ran.
- The deadlines you'll be asked about are NIST's (classical key exchange deprecated after 2030, disallowed after 2035), your sector's, and industry targets such as Microsoft's end-of-2027 target for critical systems after AI-accelerated cryptographic risk. Today the work is mostly upgrades and removing pinned configs, driven by your platform teams' release cycles; see [hybrid cryptography and crypto-agility](../concepts/crypto-agility.md).
- For an estate, run it where the servers are (CI, a cron job, the Kubernetes CronJob) and collect the JSON.

**Next:** [Share an HTML report](../guides/html-report.md) · [What post-quantum means](../concepts/what-is-pq.md) · [How pq-doctor decides](../concepts/how-it-works.md)

## A developer on a laptop { #developer }

**You are** checking your own machine: curl, git, Node, Python, Ruby, PHP, Java, Go CLIs, browsers and SSH.

```bash
pq-doctor scan                 # your runtimes and tools, inferred from their TLS libraries
pq-doctor scan --online        # optional: real requests, one per tool, to pq.cloudflareresearch.com
pq-doctor heal                 # what to upgrade, with your OS's commands (brew, apt, winget)
```

**What to expect**

- On macOS, the system `openssl`, `curl` and Python link LibreSSL, which has no ML-KEM, and you can't upgrade it. Install the Homebrew builds and put them first on `PATH`; `heal` shows how.
- Old runtime versions you keep around (nvm, pyenv, asdf) show up too. Only the ones you actually use matter.
- A ready client still needs a post-quantum server. With `--online`, `gh` can be red because api.github.com refuses ML-KEM, which isn't something you can fix.
- Your servers matter more than your laptop. If you run any, see [Running Linux servers](#servers).

**Next:** [macOS and developer laptops](../platforms/macos.md) · [Windows](../platforms/windows.md)

## Responsible for devices, apps or the network { #devices }

**You are** responsible for phones, TVs, IoT, terminals or a mobile app, where you can't install anything on the device.

```bash
sudo tcpdump -i en0 -w capture.pcap 'tcp port 443 or udp port 443 or port 53'
pq-doctor pcap capture.pcap                        # a verdict per connection, and who to fix: client or server
pq-doctor app MyApp.ipa                            # an APK, AAB or IPA: which TLS stack it ships
```

**What to expect**

- `pcap` reads only the cleartext start of each connection (and QUIC Initial packets). It decrypts nothing else. It tells you whether the client or the server held PQ back.
- Connections that started before the capture take their server's verdict when the capture shows one. Otherwise they're listed as info. Capture early, and include DNS (port 53) so servers get names.
- Device fixes usually mean a firmware or OS update from the vendor. The report gives you the evidence to ask for one.
- `app` reads the package only. It never installs or runs the app.

**Next:** [Check any device from a packet capture](../guides/pcap.md) · [Check a mobile app](../guides/apps.md)

## Running telephony or voice AI { #telephony }

**You run** Asterisk, FreeSWITCH or Kamailio, or a voice-AI stack that speaks SIP.

```bash
sudo pq-doctor scan                                # reads PBX configs (root-only): SIP TLS and SRTP
pq-doctor probe sips://pbx.example.com             # SIP over TLS from the outside
```

**What to expect**

- SIP signalling pinned below TLS 1.3 can't be post-quantum. Media is a separate question: SRTP keys come from signalling (SDES) or DTLS, and plain RTP is unencrypted.
- Without root, an unreadable PBX config is an info row that says so. Run with `sudo` to see signalling and media.

**Next:** [Telephony and voice AI](../guides/telephony.md)

## Working in a locked-down environment { #locked-down }

**You work** in a bank, the public sector, or anywhere change control asks "what does this touch?"

```bash
pq-doctor scan --plan          # what it would read, run and connect to, and the privileges: does nothing
pq-doctor scan                 # contacts nothing beyond this machine, needs no root
```

**What to expect**

- By default nothing leaves the machine: local ports only (127.0.0.1). It opens no listening port, and there's no telemetry and no update check.
- Downloads are signed and checksummed, and you can verify them before installing.
- The security page has egress allow-lists (an AWS security group, a Kubernetes NetworkPolicy and a proxy allow-list) for the opt-in modes, and maps the defaults to the AWS Well-Architected Security pillar.

**Next:** [Security, network and privileges](../reference/security.md) · [Verify a download](verify.md)

## Selling to or running National Security Systems { #cnsa2 }

**You build or run** products for US National Security Systems, or customers ask you for CNSA 2.0. New NSS purchases must support it from 1 January 2027.

```bash
pq-doctor probe vpn.example.com:443 api.example.com --profile cnsa2              # one verdict per endpoint, with the rule it failed
pq-doctor probe -f endpoints.txt --profile cnsa2 --strict --format html -o cnsa2.html   # the gate, and a report to hand over
```

**What to expect**

- It's strict, by design. TLS servers must select pure ML-KEM-1024 when a client offers it; SSH servers must list `mlkem1024-sha384` first. X25519MLKEM768 and the hybrid SecP384r1MLKEM1024 don't count. Each rule cites the section of NSA's draft profile it comes from.
- Most of today's stack fails it. OpenSSL 3.5+ can be configured for it, AWS has CNSA2 load balancer policies, and OpenSSH doesn't have the method yet. Run the gate on the endpoints that serve CNSA 2.0 clients, not on public ones.
- It's evidence of what was negotiated, not a certification. It doesn't check FIPS validation, symmetric algorithms, or ML-DSA-87 signatures.

**Next:** [CNSA 2.0](../guides/cnsa2.md)
