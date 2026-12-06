# Platforms

pq-doctor runs on Linux, macOS, Windows and FreeBSD (and builds from source on OpenBSD), and checks containers, clusters, phones and other devices from the outside. Pick what you want to check:

| You want to check | Run | Read |
|---|---|---|
| A Linux server or VM | `pq-doctor scan` | [Linux servers](linux.md) |
| Your Mac, or any developer laptop | `pq-doctor scan` | [macOS and developer laptops](macos.md) |
| A Windows machine or Windows Server | `pq-doctor scan` in PowerShell | [Windows](windows.md) |
| A FreeBSD or OpenBSD server | `pq-doctor scan` | [FreeBSD and OpenBSD](bsd.md) |
| Docker containers, images, a Kubernetes cluster | `pq-doctor docker`, `pq-doctor k8s` | [Containers and Kubernetes](containers/index.md) |
| An AWS account, a Google Cloud project, an Azure subscription | `pq-doctor cloud aws\|gcp\|azure --online` | [Cloud accounts](../guides/cloud.md) |
| A mobile app, a phone, a TV, an IoT device | `pq-doctor app`, `pq-doctor pcap` | [Mobile apps and devices](mobile/index.md) |
| Servers you can reach but not log in to | `pq-doctor probe` | [Probe endpoints](../guides/probing.md) |

On every platform, the general flow is the same: [Audit this machine](../guides/host-audit.md) explains the rows, the options and what pq-doctor sends over the network, and [Fix what's red](../guides/heal.md) explains the fix plan.

To install it on any of them, see [Installation](../getting-started/installation.md).
