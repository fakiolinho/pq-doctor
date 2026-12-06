# Check any device from a packet capture

pq-doctor can't run on a phone, a smart TV, a games console, an IoT sensor or a payment terminal. You don't need it to. The start of every TLS and SSH connection is sent in the clear: the client's ClientHello lists the key-exchange groups it supports, and the server's ServerHello says which one it picked. A packet capture taken next to the device has all of it.

```bash
pq-doctor pcap phone.pcap
```

```
pq-doctor · pcap · 3 layers checked

  x tls cloudflare.com:443  not PQ        2 connections, 1 post-quantum; server chose
                                          X25519MLKEM768; client offered only classical groups
                                          (X25519), server chose X25519
  + tls www.google.com:443  post-quantum  server chose X25519MLKEM768
  x ssh 140.82.121.3:22     not PQ        2 connections, 1 post-quantum; negotiated
                                          mlkem768x25519-sha256 (server 91c8027f); client
                                          OpenSSH_10.0 offered only classical key exchanges,
                                          negotiated curve25519-sha256

  1 post-quantum · 2 not PQ
  Add -v to list the 5 items behind 3 rows.
  3 TLS handshakes, 2 post-quantum; 2 SSH key exchanges, 1 post-quantum (from 130 packets).
  pq-doctor read only the handshakes; it wrote and sent nothing.
```

Each row is one server the device talked to (see [What the rows mean](#what-the-rows-mean)), not a layer of your stack. Nothing is installed on the device, and pq-doctor doesn't need to be on the network: copy the capture to any machine with pq-doctor and read it there.

## Take a capture

pq-doctor reads `.pcap` and `.pcapng` files from tcpdump, Wireshark, dumpcap and tshark. It needs to see the **start** of each connection, so start capturing first, then make the device connect: open the app, restart it, toggle Wi-Fi or reboot the device.

**On a machine you control** (a server, a laptop, a container host):

```bash
sudo tcpdump -i any -w capture.pcap 'tcp port 443 or tcp port 22 or udp port 443'
# use the device or the app, then Ctrl-C
pq-doctor pcap capture.pcap
```

**For a phone, TV or IoT device**, capture where its traffic passes:

- **Laptop hotspot.** Share your laptop's connection as a Wi-Fi hotspot (macOS: Internet Sharing; Windows: Mobile hotspot; Linux: `nmcli device wifi hotspot`), join the device to it, and capture on the hotspot interface (`bridge100` on macOS; on Linux, the Wi-Fi interface, e.g. `wlan0`). In Wireshark, pick that interface and save as pcapng.
- **Router or firewall.** Many routers and firewalls have a packet capture page (pfSense, OPNsense, MikroTik's packet sniffer) or can run tcpdump (OpenWrt): capture on the LAN interface, filtered by the device's IP (`host 192.168.1.23`).
- **Mirror port.** A managed switch can copy a port's traffic to another port (SPAN / port mirroring). Plug the device into the mirrored port and capture on a laptop connected to the mirror port.

Filters keep the file small without losing anything pq-doctor reads:

```bash
sudo tcpdump -i bridge100 -w tv.pcap 'host 192.168.2.5 and (tcp port 443 or tcp port 22 or udp port 443)'
```

## What the rows mean

There's one row per server and protocol: `tls <name>:<port>` when the client sent a server name (SNI), otherwise `tls <ip>:<port>`, and `ssh <ip>:<port>`. `-v` lists each connection under its row (client address → server address) with its own verdict. A row is **not PQ** if any of its connections was classical, **post-quantum** if the rest were, and **unknown** if none had a visible handshake.

| Detail | What happened | Who has to change |
|---|---|---|
| `server chose X25519MLKEM768` | Post-quantum. | Nobody. |
| `client offered X25519MLKEM768 but server chose X25519` | The device was ready; the server picked a classical group. | The server. Run `pq-doctor probe <name>` on it to confirm. |
| `client offered X25519MLKEM768 but server chose TLS 1.2 with secp256r1` | The server only speaks TLS 1.2, which has no PQ groups. | The server: enable TLS 1.3. |
| `client offered only classical groups (X25519, secp256r1), server chose X25519` | The device can't do PQ, so no server could have made this connection PQ. | The device: OS, app or firmware update, or the vendor. |
| `client offered X25519MLKEM768; the server's reply isn't in the capture` | Only one direction was captured, or the connection failed. | No verdict: capture both directions. |
| `handshake not in the capture` | The connection was already open when the capture started. | No verdict: start capturing first, then reconnect. |
| `negotiated mlkem768x25519-sha256` | SSH: the first key exchange the client lists that the server also supports. | Nobody. |

`--fix` prints the steps for each red row, split by side: server fixes come from the same remedies as `probe`, client fixes say what to update on the device. `--json`, `--cbom` and `--strict` work as for every command.

## QUIC (HTTP/3)

Browsers and many apps (Chrome, Brave, Safari, iCloud) use QUIC over UDP/443 when the server supports it. QUIC carries the same TLS 1.3 handshake as TCP, inside encrypted **Initial** packets. Their keys aren't secret: they're derived from the Destination Connection ID the client picked for its first packet and a salt published in the standard (RFC 9001 §5.2), so anyone who sees that packet can compute them. pq-doctor does exactly that for QUIC version 1 and version 2 (RFC 9369): it decrypts the client's and the server's Initial packets, puts the ClientHello back together (with an ML-KEM key share it's 1.2 to 2 KB and spans two packets, often split and reordered), reads the ServerHello, and judges the connection like TLS over TCP. Rows are labelled `quic <name>:443`, and the details read the same as for TLS (`server chose X25519MLKEM768`).

It also follows a server's Retry (the client's next Initial uses new keys) and skips the Handshake and 0-RTT packets that share a datagram with an Initial; those use keys from the TLS handshake itself, which pq-doctor never has. Only the Initial packets are decrypted: nothing after the handshake can be.

A QUIC connection still gets no verdict when its first Initial packets aren't in the capture (it started before the capture did, or the ClientHello is incomplete), or when it uses a QUIC version other than 1 and 2. Those are counted in an **info** row, `quic (UDP/443)`, with the reason. Capture `udp port 443` along with TCP (the filters above do) and start the capture before the app connects.

## Limits

- The start of each connection must be in the capture. Connections that were open before the capture started get no verdict.
- QUIC: versions 1 and 2, on UDP port 443.
- TLS session resumption without a new key exchange (PSK only) and TLS hidden inside other protocols (STARTTLS, PostgreSQL) aren't read. Captures are read as TCP streams; IP fragments are skipped.
- pq-doctor keeps at most 64 KiB from the start of each direction of a connection, and 256 MiB in total. For very large captures, filter to ports 443 and 22 first, or split with `editcap -c`.
- Link types: Ethernet (with VLAN tags), Linux cooked capture (`-i any`: SLL and SLL2), raw IP and loopback. Compressed files (`.pcap.gz`) need `gunzip` first.

## Privacy

A capture holds metadata about everything on the wire while it ran: which devices talked to which servers, when, and server names. Capture only devices and networks you're allowed to, keep the filter tight, and delete the file when you're done. pq-doctor only reads the handshakes from the file: it decrypts nothing but QUIC Initial packets (whose keys anyone can compute, see above), doesn't write or change the file, and sends nothing anywhere.
