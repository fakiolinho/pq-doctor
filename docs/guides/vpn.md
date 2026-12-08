# VPNs and appliances

Site-to-site VPNs carry whole networks' traffic for years, and the boxes that terminate them are often appliances whose cryptography changes only with a firmware upgrade. A VPN whose key exchange is classical can be recorded today and decrypted later ("harvest now, decrypt later"), whatever runs inside it.

## What pq-doctor checks

| Layer | How | Command |
|---|---|---|
| **IKEv2 / IPsec gateway** (any vendor) | One IKE_SA_INIT over UDP that offers ML-KEM as RFC 9370 additional key exchanges; reads what the responder chose | `pq-doctor probe ike://vpn.example.com` |
| **strongSwan** on this machine | Version (`swanctl --version`, `ipsec --version`) and each connection's `proposals` in `swanctl.conf` (and `ike=` in `ipsec.conf`) | `pq-doctor scan` |
| **Libreswan** on this machine | Version (`ipsec --version`) and each `conn`'s `ike=` in `ipsec.conf` and `ipsec.d/*.conf` | `pq-doctor scan` |
| **WireGuard** on this machine | `wg` installed or `/etc/wireguard` present: always classical; counts peers with a PresharedKey | `pq-doctor scan` |
| **Appliances** (FortiGate, NetScaler) | Recognised from their default TLS certificate on a probed port | `pq-doctor probe https://fw.example.com` |

## The IKE probe

```sh
pq-doctor probe ike://vpn.example.com          # UDP 500
pq-doctor probe vpn.example.com:500            # the same
pq-doctor probe ike://vpn.example.com:4500     # NAT traversal port (non-ESP marker added)
```

pq-doctor sends an IKEv2 IKE_SA_INIT request ([RFC 7296](https://www.rfc-editor.org/rfc/rfc7296) §1.2) with four proposals: AES-GCM and AES-CBC suites, each once with and once without ML-KEM. The classical groups offered are x25519, ecp256, ecp384, ecp521 and modp2048/3072/4096. The ML-KEM proposals add ML-KEM-768, ML-KEM-1024 and ML-KEM-512 (or NONE) in additional key exchanges 1 to 3, with the INTERMEDIATE_EXCHANGE_SUPPORTED notification that [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370) §2.2.1 requires with them. The proposals without ML-KEM are there because a responder that doesn't know RFC 9370 must reject any proposal with a transform type it doesn't understand (RFC 7296 §3.3.6).

The responder's IKE_SA_INIT answer names the proposal it chose:

| Answer | Verdict |
|---|---|
| A classical group **plus** an ML-KEM additional key exchange | **PQ ready** (hybrid) |
| INVALID_KE_PAYLOAD asking for ML-KEM as the only key exchange | **PQ ready** (ML-KEM alone) |
| A classical group only (no additional key exchange, or NONE) | **Not PQ ready**. The detail says whether the responder knows RFC 9370 but has no ML-KEM configured |
| An IKEv1 answer | **Not PQ ready** |
| INVALID_KE_PAYLOAD for a classical group | pq-doctor retries once with that group |
| COOKIE ([RFC 7296](https://www.rfc-editor.org/rfc/rfc7296) §2.6) | pq-doctor retries with the cookie |
| NO_PROPOSAL_CHOSEN, another error, no answer | **Unknown** |

**Read-only.** pq-doctor never sends IKE_AUTH and never completes a security association: no identity, no secret and no tunnel. The responder keeps a half-open IKE SA until its own timeout drops it, as it does for any initiator that goes away. A probe sends at most four requests (the first, a cookie retry, one retry with the group the responder asks for, and a cookie after that), each at most twice, and `--rate` and `--parallel` apply as for other probes. Air-gapped, `ike://` targets elsewhere are refused before any lookup, like TCP targets.

**Limits.** Gateways that answer only known peers (by source address) don't answer at all, and the row is unknown: run the probe from a peer's address. A gateway that requires another additional key exchange first (say, a non-ML-KEM one in ADDKE1 and ML-KEM in ADDKE2) can reject pq-doctor's proposals. ML-KEM is never offered as the first key exchange: the draft allows it, but large KE payloads can't be fragmented in IKE_SA_INIT.

### Key exchange values

From the IANA [IKEv2 registry](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml) (Transform Type 4, Key Exchange Method):

| ID | Method | Source |
|---|---|---|
| 35 | ML-KEM-512 | [draft-ietf-ipsecme-ikev2-mlkem](https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/) (in the RFC Editor queue) |
| 36 | ML-KEM-768 | as above |
| 37 | ML-KEM-1024 | as above |
| 31 | Curve25519 | RFC 8031 |
| 19, 20, 21 | ECP 256, 384, 521 | RFC 5903 |
| 14, 15, 16 | MODP 2048, 3072, 4096 | RFC 3526 |

Additional Key Exchange 1 to 7 are transform types 6 to 12 ([RFC 9370](https://www.rfc-editor.org/rfc/rfc9370)). The JSON evidence names methods as strongSwan does: `x25519`, `ecp256`, `mlkem768`.

## strongSwan

strongSwan supports ML-KEM from **6.0.0** ([release notes](https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html)), through its `ml` plugin, OpenSSL 3.5+ (from 6.0.2) or AWS-LC, Botan 3.6+ or wolfSSL 5.7.4+. The keywords are `mlkem512`, `mlkem768` and `mlkem1024`, added as additional key exchanges with a `ke1_` to `ke7_` prefix ([proposals](https://docs.strongswan.org/docs/latest/config/proposals.html)):

```
connections {
  site-a {
    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768
  }
}
```

| `proposals` | Row |
|---|---|
| Every proposal has ML-KEM | **PQ ready** |
| ML-KEM plus a classical proposal, or `ke1_none` (ML-KEM optional) | **Partly ready**: classical peers still get a classical tunnel |
| No ML-KEM, or no `proposals` (the default has none) | **Not PQ ready** |

Before 6.0 the row is not PQ ready whatever the config says. Per-connection verdicts are items: `--verbose` shows them.

## Libreswan

Libreswan **5.4** added RFC 9370 additional key exchanges and ML-KEM-768 (NSS 3.118.1 or newer; [CHANGES](https://github.com/libreswan/libreswan/blob/main/CHANGES)). The keyword is `ml_kem_768`, as the key exchange or with `addke1=` ([proposals syntax](https://github.com/libreswan/libreswan/blob/v5.4/configs/d.ipsec.conf/sect/proposals.txt)), and IKE_INTERMEDIATE has to be on:

```
conn site-a
    ike=aes_gcm256-sha2_384;dh31;addke1=ml_kem_768
    intermediate=yes
```

IKEv1 connections (`ikev2=no`) are not PQ ready.

## WireGuard and Rosenpass

WireGuard's handshake is Noise with Curve25519 ([protocol](https://www.wireguard.com/protocol/)): not post-quantum, and there is no setting that changes that. Its optional PresharedKey is mixed into the handshake "for post-quantum resistance" ([wg(8)](https://git.zx2c4.com/wireguard-tools/plain/src/man/wg.8)), but only if the key itself was exchanged over a post-quantum or offline channel. pq-doctor reports WireGuard as **not PQ ready** and says how many peers set a PresharedKey, from `wg show all preshared-keys` (as root) or the wg-quick configs in `/etc/wireguard`. It keeps only whether each peer has a key, never the key.

[Rosenpass](https://rosenpass.eu/) runs next to WireGuard and sets the PresharedKey from a post-quantum key exchange (Classic McEliece and Kyber). When `rosenpass` is installed the row says so; pq-doctor can't tell which peers it covers, so the verdict stays classical.

WireGuard configs are root-only: without sudo the row is unknown and the scan ends with a line saying sudo shows more.

## One hop out: appliances

With `scan --domain`, pq-doctor probes your name the way a visitor does and compares it with the inside view. When they differ, something in front terminates TLS: a CDN, a load balancer, or an appliance. `probe https://host` from outside shows the same thing. The appliance's TLS stack comes from its firmware, so the fix belongs to the network team or the vendor, not to the server's package manager.

When the outside row presents an appliance's **default certificate** or a **documented response header/cookie**, a classical row adds "likely &lt;vendor&gt;" and the fix says **fix owned by: appliance firmware or configuration (network team / vendor)** with the vendor's documentation.

| Appliance | Recognised by | Vendor PQC documentation |
|---|---|---|
| Fortinet (FortiGate and other Fortinet products) | Issuer `fortinet-subca…` (the factory certificate) or subject CN `FortiGate` ([Fortinet community](https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-The-Fortinet-Factory-certificate-shows-CN/ta-p/424996)) | [FortiOS 7.6: PQC for IPsec key exchange](https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/229631) |
| Citrix NetScaler | Self-signed `CN=default XXXXXX` (`ns-server-certificate`, [NetScaler docs](https://docs.netscaler.com/us/en/citrix-adc/current-release/ssl/ssl-certificates/install-link-and-update-certificates.html)); or an `NSC_…` cookie, `NS-CACHE`/`NetScaler` `Server` header, or `X-Citrix` header | [Hybrid PQC on the front end](https://docs.netscaler.com/en-us/citrix-adc/current-release/ssl/hybrid-pqc.html) |
| F5 BIG-IP | A `BIGipServer…` persistence cookie; a `BigIP`/`BIG-IP` `Server` header; or an `X-F5` header (its default `CN=localhost.localdomain` is shared with other systems, so the certificate alone is not enough) | [BIG-IP 17.5.1: X25519MLKEM768 in TLS 1.3](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-release-notes/big-ip-new-features.html) |

pq-doctor sends one `HEAD /` after the mixed handshake on HTTPS port 443, and keeps only the header names and values it needs to recognise these vendors. A generic `Server: nginx` is never called an appliance.

Left out because the evidence isn't distinctive enough: **Cisco ASA/FTD** (its temporary self-signed certificate has no documented name), **Palo Alto** PAN-OS, and any appliance whose headers don't name it. For these, the vendors' own documentation:

- Palo Alto PAN-OS 11.2 and 12.1+: [post-quantum IKEv2 VPNs (RFC 9242 and RFC 9370)](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/support-for-quantum-features)
- Cisco IOS XE 26.1: [ML-KEM for IPsec](https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9) (a Cisco blog post; no ASA/FTD guide found)

The fleet report gives these rows their own cause, **TLS ends on an appliance in front**, so they don't land in the server team's queue. There is no version recommendation without the vendor's source: the row links what the vendor documents and says who owns the upgrade.

## Fixing

`pq-doctor probe ike://vpn.example.com --fix` and `pq-doctor scan --fix` give the steps: strongSwan 6.0+ with `ke1_mlkem768`, Libreswan 5.4+ with `addke1=ml_kem_768` and `intermediate=yes`, the vendor's firmware for appliances, Rosenpass for WireGuard. Both ends of a tunnel have to support RFC 9370; keep a classical proposal for peers that don't until they are upgraded, then remove it.
