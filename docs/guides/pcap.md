# Check any device from a packet capture

pq-doctor can't run on a phone, a smart TV, a games console, an IoT sensor or a payment terminal. You don't need it to. The start of every TLS and SSH connection is sent in the clear: the client's ClientHello lists the key-exchange groups it supports, and the server's ServerHello says which one it picked. A packet capture taken next to the device has all of it.

```bash
pq-doctor pcap phone.pcap
```

```
pq-doctor · pcap · 4 layers checked

  Clients holding PQ back (they offered only classical key exchange; fix the client):
    - likely Go (crypto/tls), JA4 t13d1906h1_9dc949149365_89f0fdc2cee7: 7 connections to
      updates.example.net:443 (7)
  Servers refusing ML-KEM (the client offered it; fix the server):
    - api.example.com:443: 12 connections, chose X25519

  x tls api.example.com:443      not PQ ready  12 connections, 0 post-quantum: client offered
                                               X25519MLKEM768 but server chose X25519
  x tls updates.example.net:443  not PQ ready  7 connections, 0 post-quantum: client offered only
                                               classical groups (X25519, secp256r1, secp384r1,
                                               secp521r1), server chose X25519
  + tls cdn.example.org:443      PQ ready      8 connections, 5 post-quantum; 5 × server chose
                                               X25519MLKEM768; 3 × started before the capture: the
                                               same server chose X25519MLKEM768 for other
                                               connections, so it accepts ML-KEM (this connection's
                                               client wasn't observed)
  i started before the capture   info          2 connections started before the capture: no
                                               handshake to judge (1 server:
                                               telemetry.example.com:443). Start the capture before
                                               the apps connect, or restart the app while capturing.
                                               `pq-doctor pcap --probe` checks the named servers
                                               directly.

  1 PQ ready · 2 not PQ ready · 1 info
  Add -v to list the 3 items behind 2 rows.
  24 TLS handshakes, 5 post-quantum; 5 started before the capture (3 judged by the same server's
  other handshakes) (from 107 packets).
  Servers that sent no name are named from other connections' SNI and the capture's DNS answers (1
  address).
  pq-doctor read only the handshakes; it wrote and sent nothing.
```

Each row is one server the device talked to (see [What the rows mean](#what-the-rows-mean)), not a layer of your stack. Nothing is installed on the device, and pq-doctor doesn't need to be on the network: copy the capture to any machine with pq-doctor and read it there.

## Take a capture

pq-doctor reads `.pcap` and `.pcapng` files from tcpdump, Wireshark, dumpcap and tshark. It needs to see the **start** of each connection, so start capturing first, then make the device connect: open the app, restart it, toggle Wi-Fi or reboot the device. Include DNS (port 53) in the filter: the answers name servers that don't send a name in their handshake.

**On a Mac**, capture through the pktap pseudo-interface: tcpdump then writes pcapng with the process behind every packet, and pq-doctor shows it (`client: Mail`) and groups the clients to fix by process. Start it before the apps you want to check, or quit and reopen them while it runs:

```bash
sudo tcpdump -i pktap,en0 -w capture.pcapng 'tcp port 443 or tcp port 22 or port 53 or udp port 443'
# use the apps, then Ctrl-C
pq-doctor pcap capture.pcapng
```

`pktap,all` adds loopback and VPN tunnel interfaces. A plain `-i en0` capture works too, without process names.

**On Linux** (a server, a laptop, a container host):

```bash
sudo tcpdump -i any -w capture.pcap 'tcp port 443 or tcp port 22 or port 53 or udp port 443'
# start or restart the app, use it, then Ctrl-C
pq-doctor pcap capture.pcap
```

**For a phone, TV or IoT device**, capture where its traffic passes:

- **Laptop hotspot.** Share your laptop's connection as a Wi-Fi hotspot (macOS: Internet Sharing; Windows: Mobile hotspot; Linux: `nmcli device wifi hotspot`), join the device to it, and capture on the hotspot interface (`bridge100` on macOS; on Linux, the Wi-Fi interface, e.g. `wlan0`). In Wireshark, pick that interface and save as pcapng.
- **Router or firewall.** Many routers and firewalls have a packet capture page (pfSense, OPNsense, MikroTik's packet sniffer) or can run tcpdump (OpenWrt): capture on the LAN interface, filtered by the device's IP (`host 192.168.1.23`).
- **Mirror port.** A managed switch can copy a port's traffic to another port (SPAN / port mirroring). Plug the device into the mirrored port and capture on a laptop connected to the mirror port.

Filters keep the file small without losing anything pq-doctor reads:

```bash
sudo tcpdump -i bridge100 -w tv.pcap 'host 192.168.2.5 and (tcp port 443 or tcp port 22 or port 53 or udp port 443)'
```

## The summary: who to fix

Above the rows, pq-doctor lists what to do, side by side:

- **Clients holding PQ back**: connections whose client offered only classical groups. No server could have made them post-quantum, so the fix is the client: update the app, the OS or the firmware, or ask the vendor. They're grouped by **process** when the capture records it (macOS pktap), otherwise by **JA4 fingerprint**: a hash of the ClientHello's TLS version, cipher suites, extensions and signature algorithms ([FoxIO's JA4](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)). The same software gives the same JA4 whichever server it talks to, so one line is one program, with the servers it reached. pq-doctor names the likely TLS stack from the group list each library sends by default: Chromium/BoringSSL (GREASE, X25519, P-256, P-384), Apple's system TLS (GREASE and P-521), Go, the JDK (with X448 and the FFDHE groups), OpenSSL (X25519, P-256, X448, ...), Firefox/NSS, BoringSSL without GREASE (typically Node.js inside an Electron app) and rustls. It's a guess: an app can change its list.
- **Servers refusing ML-KEM**: servers that chose a classical group although the client offered ML-KEM, by name, with the group they chose. The fix is the server (`pq-doctor probe <name>` to confirm, `--fix` for how).
- **Local network**: servers on private, link-local and unique local addresses (192.168.x.x, 10.x.x.x, fe80::, fd00::): printers, NAS boxes, phones and other devices on your network, listed on their own because you fix them differently.

`--json` has the same as `summary`, next to `findings`.

## What the rows mean

There's one row per server and protocol: `tls <name>:<port>` when the client sent a server name (SNI), otherwise the name from another connection's SNI to the same address or from a DNS answer in the capture (following CNAMEs back to the name that was looked up), else `tls <ip>:<port>`. SSH rows are named the same way. Servers on dynamic ports (49152 and up, typical of peer-to-peer links between local devices) get one row per address.

Identical connections are counted, not repeated: a row reads `74 connections, 0 post-quantum: client offered only classical groups (...)`. When a row holds different kinds of connection, `-v` lists each kind once with its count (and the process, on pktap captures). `--json` lists every connection under `connections`, with its addresses, JA4, likely stack, process and verdict.

A row is **not PQ ready** if any of its connections was classical, **PQ ready** if the rest were, **unknown** if none had a verdict, and **info** if it only holds connections that started before the capture.

Group names follow the IANA TLS Supported Groups registry, including deprecated curves (`sect571r1`, `brainpoolP512r1`) that old clients still list. GREASE values (random placeholders clients add on purpose) are shown as `GREASE` and never count.

| Detail | What happened | Who has to change |
|---|---|---|
| `server chose X25519MLKEM768` | Post-quantum. | Nobody. |
| `client offered X25519MLKEM768 but server chose X25519` | The device was ready; the server picked a classical group. | The server. Run `pq-doctor probe <name>` on it to confirm. |
| `client offered X25519MLKEM768 but server chose TLS 1.2 with secp256r1` | The server only speaks TLS 1.2, which has no PQ groups. | The server: enable TLS 1.3. |
| `client offered only classical groups (X25519, secp256r1), server chose X25519` | The device can't do PQ, so no server could have made this connection PQ. | The device: OS, app or firmware update, or the vendor. |
| `client offered X25519MLKEM768; the server's reply isn't in the capture` | Only one direction was captured, or the connection failed. | No verdict: capture both directions. |
| `started before the capture: the same server chose X25519 although other connections offered ML-KEM (inferred)` | The connection was already open, but the capture has a handshake with the same server (address and port, or the same name elsewhere) where it refused ML-KEM. | The server. |
| `started before the capture: the same server chose X25519MLKEM768 for other connections, so it accepts ML-KEM` | The server is ready; this connection's client wasn't seen. Info, not PQ ready. | Nobody on the server side. |
| `started before the capture: no handshake to judge` | Nothing in the capture shows this server. All of these share one info row that lists their servers. | Start capturing first, then reconnect; or add `--probe`. |
| `negotiated mlkem768x25519-sha256` | SSH: the first key exchange the client lists that the server also supports. | Nobody. |

`--fix` prints the steps for each red row, split by side: server fixes come from the same remedies as `probe`, client fixes say what to update on the device. `--json`, `--cbom` and `--strict` work as for every command.

## Connections that started before the capture

Apps keep connections open for minutes or hours, so a capture always starts in the middle of some of them. Their handshake isn't in the file, but often a handshake with the same server is: pq-doctor then gives them that server's side of the verdict, marked **inferred**:

- The server chose a classical group when another connection offered ML-KEM: **not PQ ready** (the server side is the problem whoever the client was).
- The server chose ML-KEM for another connection: **info**, "server accepts ML-KEM". This connection's client wasn't seen, so pq-doctor can't say it was PQ ready.
- The server only ever saw classical clients: **info**, its ML-KEM support is unknown.

The rest, with nothing in the capture about their server, share one **info** row, `N connections started before the capture: no handshake to judge`, with their servers (by name when DNS or SNI gave one) under `-v`. To judge them, start the capture before the apps connect, or restart the apps while it runs.

### `--probe`

```bash
pq-doctor pcap --probe --online capture.pcap
```

With `--probe`, pq-doctor contacts the named servers in that row and does the same TLS handshakes as `pq-doctor probe` (once offering only ML-KEM groups, once the usual mix; no HTTP request, no credentials): a server that accepts ML-KEM gets an info row, one that refuses it a **not PQ ready** row. It's off by default, because it sends traffic to servers from the capture, maybe from a different network than the one captured, and it needs `--online` too: `--probe` alone stops with an error, since nothing leaves the machine without `--online`. Each probe is a TLS handshake to the server's name on the port the capture saw (usually 443/tcp); `pq-doctor pcap --probe --online capture.pcap --plan` lists them without contacting anything ([Security, network and privileges](../reference/security.md)). Servers known only by address aren't probed: without a name, the handshake might reach a different site on a shared address.

## QUIC (HTTP/3)

Browsers and many apps (Chrome, Brave, Safari, iCloud) use QUIC over UDP/443 when the server supports it. QUIC carries the same TLS 1.3 handshake as TCP, inside encrypted **Initial** packets. Their keys aren't secret: they're derived from the Destination Connection ID the client picked for its first packet and a salt published in the standard (RFC 9001 §5.2), so anyone who sees that packet can compute them. pq-doctor does exactly that for QUIC version 1 and version 2 (RFC 9369): it decrypts the client's and the server's Initial packets, puts the ClientHello back together (with an ML-KEM key share it's 1.2 to 2 KB and spans two packets, often split and reordered), reads the ServerHello, and judges the connection like TLS over TCP. Rows are labelled `quic <name>:443`, and the details read the same as for TLS (`server chose X25519MLKEM768`).

It also follows a server's Retry (the client's next Initial uses new keys) and skips the Handshake and 0-RTT packets that share a datagram with an Initial; those use keys from the TLS handshake itself, which pq-doctor never has. Only the Initial packets are decrypted: nothing after the handshake can be.

A QUIC connection still gets no verdict when its first Initial packets aren't in the capture (it started before the capture did, or the ClientHello is incomplete), or when it uses a QUIC version other than 1 and 2. Those are counted in an **info** row, `quic (UDP/443)`, with the reason. Capture `udp port 443` along with TCP (the filters above do) and start the capture before the app connects.

## Limits

- The start of each connection must be in the capture for its own verdict. Connections that were open before the capture started get their server's verdict when the capture shows one (see above), else no verdict.
- Names come from DNS answers sent in the clear. Lookups over DNS-over-HTTPS or DNS-over-TLS (browsers often use them) don't show, so their servers are named only by SNI from other connections.
- Process names need a macOS pktap capture (pcapng). Other captures, and pcapng files from Wireshark or Linux, don't record processes. The names are the ones macOS records, which may be shortened.
- QUIC: versions 1 and 2, on UDP port 443.
- TLS session resumption without a new key exchange (PSK only) and TLS hidden inside other protocols (STARTTLS, PostgreSQL) aren't read. Captures are read as TCP streams; IP fragments are skipped.
- pq-doctor keeps at most 64 KiB from the start of each direction of a connection, and 256 MiB in total. For very large captures, filter to ports 443 and 22 first, or split with `editcap -c`.
- Link types: Ethernet (with VLAN tags), Linux cooked capture (`-i any`: SLL and SLL2), raw IP and loopback. Compressed files (`.pcap.gz`) need `gunzip` first.

## Privacy

A capture holds metadata about everything on the wire while it ran: which devices talked to which servers, when, and server names. Capture only devices and networks you're allowed to, keep the filter tight, and delete the file when you're done. pq-doctor only reads the handshakes, DNS answers and process names from the file: it decrypts nothing but QUIC Initial packets (whose keys anyone can compute, see above), doesn't write or change the file, and, unless you add `--probe`, sends nothing anywhere. pktap captures also record which app made each connection: treat them as more sensitive still.
