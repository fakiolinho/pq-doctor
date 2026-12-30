# macOS and developer laptops

```bash
pq-doctor scan
```

A laptop is a different machine from a server. It rarely serves anything, but it holds a dozen runtime versions, CLIs built with different Go releases, several browsers, a VPN and your SSH keys. The scan looks at all of them, on macOS and on Linux desktops alike.

[Audit this machine](../guides/host-audit.md) lists the server and outbound rows and every option. This page covers the rows you'll see on a workstation and what's specific to macOS.

## Do I need `sudo`?

No. Everything on a laptop runs as you, and pq-doctor checks it as you. Root adds one thing: macOS's `lsof` lists only your own processes, so the **Listening services** row can't attribute ports owned by other users (system daemons, a database installed as a service) without it. The scan's last line says when that happened; to include them, run `sudo pq-doctor scan`. See [Security, network and privileges](../reference/security.md).

## The workstation rows

These rows appear when the software is there:

| Row | What it checks |
|---|---|
| **Node.js / Python / Ruby / PHP / Bun / Deno versions, Java runtimes installed** | *Every* installed version or runtime, not just the one on PATH: nvm, fnm, volta, pyenv, uv, rbenv, rvm, asdf, SDKMAN!, Homebrew, Herd, the usual JDK locations and bundled `jre`/`jbr` directories. Shows how many are PQ and lists the classical ones. Add `-v` for one line each. A listening JVM's environment isn't readable on macOS, so a Java row is unknown unless the command line pins the groups. |
| **`<tool>` (Go CLI)** | `gh`, `kubectl`, `docker`, `helm`, `terraform`, `hugo`, `minikube` and ~30 more. Reads the Go version embedded in the binary: Go 1.24+ means PQ by default. `gh` is also tested against the hosts it's logged in to, since the server has to accept PQ too. `GODEBUG=tlsmlkem=0` turns them all red. |
| **Homebrew (brew)**, **git over HTTPS**, **nvm downloads** | The tools that download for you, each tested with a real request: Homebrew's own curl and portable Ruby, the curl git uses for HTTPS, and the first curl on PATH for nvm |
| **Browsers** | Chrome, Firefox, Brave, Edge, ...: their version against the first release with PQ by default. Safari: the macOS version, since it uses the system TLS |
| **macOS system TLS** | macOS 26+: URLSession and Network.framework offer X25519MLKEM768 |
| **VPN apps** | WARP, WireGuard, OpenVPN Connect, AnyConnect, FortiClient, Nord, Proton, Mullvad |
| **SSH keys (~/.ssh)** | Key types and sizes (authentication: classical everywhere for now, so this is an **info** row); `-v` lists each key with type, size and comment |
| **Docker containers** | A pointer to `pq-doctor docker` when containers are running. Add `-v` for one line per container. |

Add `-v` to see each version, key and container behind a summary row:

```
$ pq-doctor scan -v
  ~ Node.js versions installed  partly ready  3 of 12 installed versions PQ
      └ 22.23.5                 PQ ready      OpenSSL 3.5.9 · nvm · ~/.nvm/versions/node/v22.23.5/bin/node
      └ 22.13.0                 not PQ ready  OpenSSL 3.0.15 · nvm · ~/.nvm/versions/node/v22.13.0/bin/node
      ...
  x Ruby versions installed     not PQ ready  0 of 2 installed versions PQ
      └ 2.7.5                   not PQ ready  OpenSSL 1.1.1 · rbenv · ~/.rbenv/versions/2.7.5/bin/ruby
      └ 2.6.10                  not PQ ready  LibreSSL 3.3.6 · system · /usr/bin/ruby · first on PATH
```

## On macOS

- **Apple's own command-line tools are classical.** `/usr/bin/curl`, `/usr/bin/ruby`, `/usr/bin/python3` and Apple's git use LibreSSL, which has no ML-KEM. They show up as **System OpenSSL**, **curl outbound** and **git over HTTPS** rows that are not PQ ready.
- **Homebrew's are not.** The **Homebrew OpenSSL** row tests the `openssl@3` Homebrew installed, which Homebrew's curl, PHP, Python and Ruby use. With it current and Homebrew's tools first on your `PATH`, those rows turn PQ ready. `pq-doctor heal` gives the `brew` commands.
- **Apple's TLS is post-quantum from macOS 26.** Apps that use URLSession or Network.framework, and Safari, offer X25519MLKEM768 on macOS 26 and later. On older macOS they're classical whatever Safari's version.

So a Mac with many classical rows is usually a Mac with old runtime versions and Apple's LibreSSL tools first on `PATH`. Your browsers and macOS's own TLS are usually post-quantum already. Remove the versions you don't use, put Homebrew's `openssl` and `curl` first, and run the scan again.

## On a Linux desktop

The same workstation rows appear (runtime versions, Go CLIs, browsers, SSH keys, Docker containers), next to the server rows from [Linux servers](linux.md): the system OpenSSL and, on Fedora, the system crypto policy. The **macOS system TLS** and **Homebrew OpenSSL** rows don't apply.

## Next

- [Fix what's red](../guides/heal.md): `pq-doctor heal` turns each red row into commands for your machine
- [Check a mobile app](../guides/apps.md): if you build one, check what it ships
- [Probe endpoints](../guides/probing.md): the APIs your code calls
