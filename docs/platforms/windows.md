# Windows

```powershell
irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex   # or: winget install fakiolinho.pq-doctor (pending review)
pq-doctor scan
```

winget's first package is still in Microsoft's review ([#498206](https://github.com/microsoft/winget-pkgs/pull/498206)); `install.ps1` and Scoop work today.

On Windows, most TLS goes through **Schannel**, Windows' own TLS library: IIS, RDP, .NET, PowerShell and `curl.exe` all use it. Schannel can do hybrid ML-KEM on current builds, but **leaves it disabled by default**. So on Windows the main question is usually not "upgrade what?" but "is it switched on, and is a Group Policy switching it off again?"

[Audit this machine](../guides/host-audit.md) lists the general rows and every option. [Installation](../getting-started/installation.md) has every way to install (script, winget, Scoop, `.zip`).

## The Windows rows

| Row | What it checks |
|---|---|
| **Windows Schannel** | Windows' own TLS. Reads the active group list (`Get-TlsEccCurve`), the Group Policy curve list and the build. Schannel supports `X25519_MLKEM768` from Windows 11 24H2/25H2 build 26100.8514 (KB5089573) and Windows Server 2025 (KB5099536), but **leaves it disabled by default**. |
| **PowerShell outbound (Schannel)** | A real request through `Invoke-WebRequest`, reading back the group negotiated |
| **IIS** | When IIS is installed: it inherits the Schannel verdict; the live HTTPS row checks what it actually negotiates |
| **RDP (:3389)** | When Remote Desktop listens: RDP's own negotiation, then a TLS handshake |

The scan also checks what it finds on `PATH`, as on any machine: Windows' `curl.exe` (which uses Schannel, so its row shows what Windows TLS negotiates), Git's OpenSSL, Node.js, Python, PHP, Java, browsers and Go CLIs (a listening JVM's environment isn't readable on Windows, so its Java row is unknown unless the command line pins the groups), and every process listening on a TCP port (from `Get-NetTCPConnection`).

## Turning ML-KEM on

The fix plan uses:

```powershell
Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0
```

Run it from an elevated PowerShell, then run `pq-doctor scan` again.

**Watch out for Group Policy.** If the "ECC Curve Order" policy is set (common on managed machines and cloud images, including GitHub's Windows runners), it silently overrides `Enable-TlsEccCurve`. pq-doctor detects the policy and tells you to change it instead. Setting the policy list with `x25519_mlkem768` first takes effect for new connections without a reboot; pq-doctor's own CI checks exactly this on a Windows Server 2025 runner.

| Schannel row says | Meaning | Fix |
|---|---|---|
| not PQ ready, "needs an update" | This build has no ML-KEM | Windows Update to a build listed above |
| not PQ ready, "disabled (Windows' default)" | Supported, but off | `Enable-TlsEccCurve` as above |
| "set by Group Policy" | A policy list overrides the local setting | Change the *ECC Curve Order* policy |
| partly ready | Enabled, but not first | Move it to position 0 |

The [findings glossary](../reference/findings.md#schannel) has the details.

## Check Windows servers from elsewhere

`probe` checks RDP and IIS from any machine, on any OS:

```bash
pq-doctor probe rdp://win.example.com https://iis.example.com
```

## What else works on Windows

Every command runs on Windows: `probe` (and `--file` lists), `docker` with Docker Desktop, `logs`, `pcap`, `app`, `--cbom` and `heal --from`. `k8s` is meant to run as a pod inside the cluster (see [Kubernetes](../guides/kubernetes.md)).

Inside WSL, you're on Linux: install the Linux build there, and see [Linux servers](linux.md).

!!! note "VCRUNTIME140.dll was not found"
    pq-doctor 0.8.0 and earlier need the Visual C++ Redistributable. Later releases don't. See [Troubleshooting](../troubleshooting.md#windows-vcruntime140dll-was-not-found).
