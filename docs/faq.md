# FAQ

**Does pq-doctor change anything on my server?**
No. It runs version commands, reads config and performs handshakes. `heal` prints instructions; you run them. The one exception is `pq-doctor docker`: it copies its own binary to `/tmp/.pq-doctor` inside each container, runs it, and deletes it afterwards.

**Is it safe to run in production?**
Yes. Probes are ordinary TLS/SSH handshakes that are closed straight away, with no login and no application data. The heaviest thing it does is `nginx -T`.

**Does it contact anything outside my server?**
Not by default. `scan` connects only to the machine's own ports, and outbound rows are inferred from library versions. With `--online`, each runtime fetches `https://pq.cloudflareresearch.com/cdn-cgi/trace`, which reports the key exchange that runtime negotiated: the only way to prove what your PHP or Node actually does. If `gh` is installed, `--online` also does a TLS handshake (no HTTP request, no credentials) with the hosts gh is logged in to. `pq-doctor scan --plan` shows exactly what a run would contact. See [Security, network and privileges](reference/security.md).

**Does it need root?**
No. Without root it skips what it can't read (root-only nginx and Apache config, other users' processes) and ends with one line saying what root would add. Run it as root, or with the named Linux capabilities, to include those; there's no flag to set.

**Everything's post-quantum. Am I quantum-safe?**
Your *key exchange* is: recorded traffic can't be decrypted later. Authentication (certificates, SSH host keys) is reported on a separate classical-tier axis with NIST status and change dates (`--profile nist`). See [What post-quantum means](concepts/what-is-pq.md).

**My CDN says I'm post-quantum. Why is the origin red?**
The CDN protects the visitor-to-edge leg. The edge-to-origin leg, your server's outbound calls and your databases are separate connections. pq-doctor checks those.

**Why is PostgreSQL red on a brand-new OpenSSL 3.5 server?**
PostgreSQL before 18 can set only one classical curve. Upgrade to 18 and set `ssl_groups`; `heal` has the line.

**Why is Tailscale only partly ready?**
Its WireGuard tunnels don't use a PQ key exchange yet, and there's no switch for it. Use PQ protocols inside the tunnel for sensitive traffic.

**Does it check certificates?**
It reports the handshake signature scheme on every TLS row, but doesn't grade it, and probes don't validate certificates. That's deliberate: they must work against `127.0.0.1` and internal CAs.

**Windows?**
Yes: `irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex`, `winget install fakiolinho.pq-doctor` (pending Microsoft review), Scoop, or the x64/ARM64 `.zip` from a release. `probe`, `--file` lists, `docker` (with Docker Desktop), `logs`, `pcap`, `app`, `--cbom` and `heal --from` all work. The host audit on Windows checks what it finds: Windows' own `curl.exe` (which uses Schannel, so its row shows what Windows TLS negotiates), Git's OpenSSL, Node, Python, PHP, Java, browsers and Go CLIs on PATH. It also checks Windows itself: Schannel's ML-KEM setting (supported on current Windows 11 and Server 2025, but off by default), PowerShell/.NET outbound, IIS and RDP. Inside WSL, use the Linux install. See [Windows](platforms/windows.md).

**Can I check a phone, a TV or a mobile app?**
Yes, from your own machine: `pq-doctor app` reads an app package (APK, AAB, IPA, `.app`), and `pq-doctor pcap` reads a packet capture of the device's traffic. See [Mobile apps and devices](platforms/mobile/index.md).

**Which version do these docs describe?**
The latest release. The site is published when a release is, so it doesn't describe features that are only on `main`. `pq-doctor --version` tells you what you have, and `pq-doctor <command> --help` is always right for your version.

**Can I check my Docker containers?**
Yes: `pq-doctor docker` audits every running container from the host, each with its own OpenSSL and runtimes. See [Docker](guides/docker.md).

**How do I know the download is genuine?**
Images are signed with cosign (keyless), binaries and packages have GitHub build provenance, and everything is in `SHA256SUMS`. See [Verify a download](getting-started/verify.md).

**How is this different from testssl.sh, ssh-audit or SSL Labs?**
Those examine a server from outside. pq-doctor also checks the inside: outbound runtimes, localhost databases and pinned configuration. It measures what real clients negotiated, and tells you how to fix each red row. Many teams will want both views.

**Can I get a certificate that proves my application or infrastructure is post-quantum?**
There is no X.509-style “post-quantum certificate” a CA can issue to prove that. A certificate can only attest to an identity or to a signature algorithm; it cannot prove how an application negotiates keys, what it links against or what is deployed. pq-doctor instead produces a scoped, time-bounded [readiness attestation](guides/attestation.md) inside a signed evidence pack: explicit claims backed by hashed evidence, Ed25519 + ML-DSA-65 signatures, optional independent assessor endorsement (`countersign`), transparency/revocation statements and a verifier policy gate. A self-signed attestation is evidence from its signer; independent assurance comes from pinning the assessor/transparency keys and an actual assessor process.

**Is Python 3.14, Node.js 22 or JDK 25 post-quantum?**
Not by version label alone. The [version matrix](reference/version-matrix.md) lists the exact first defaults (for example JDK 25.0.5+ or 27+ (JDK 26 is not ready); Node 22.20+ or 24+; Go 1.24+ with a matching module; OpenSSL 3.5+) and why “LTS or later” is not a safe rule. Many languages inherit their OS/runtime TLS library, and configuration or crypto policy can still disable ML-KEM. Use `pq-doctor scan`, `pq-doctor probe` or `pq-doctor code` to check the actual deployment.
