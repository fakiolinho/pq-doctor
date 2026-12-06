# Telephony and voice AI

Calls are some of the most sensitive data that crosses a network: card numbers read out or keyed into an IVR, health and banking conversations, voice biometrics. They are also recorded and kept for years. That makes telephony a prime target for "harvest now, decrypt later", and every hop in a call path is a separate connection that has to be post-quantum on its own.

```
phone / softphone ─SIP─▶ SBC ─SIP─▶ PBX ─SIP─▶ carrier trunk
        │                                │
        └──────── RTP / SRTP ────────────┘──▶ ASR · TTS · LLM APIs · CCaaS
```

## What pq-doctor checks

| Layer | How | Command |
|---|---|---|
| **Asterisk (PJSIP)** signalling | Reads `pjsip.conf` and its `#include`s. Flags plain UDP/TCP transports, TLS transports pinned below 1.3 (`method=tlsv1_2`), and TLS on an OpenSSL without ML-KEM. | `sudo pq-doctor scan` |
| **Asterisk** media | Counts endpoints by `media_encryption`: `no` (plaintext RTP), `sdes`, or `dtls`. | `sudo pq-doctor scan` |
| **FreeSWITCH** signalling and media | Reads `vars.xml` and `sip_profiles/*.xml`: `internal_ssl_enable`, `sip_tls_version`, `tls-version`, `rtp_secure_media`. | `sudo pq-doctor scan` |
| **Kamailio** | Reads `kamailio.cfg` (`WITH_TLS`, `enable_tls`, `tls:` listeners) and `tls.cfg` (`method`). | `sudo pq-doctor scan` |
| **SIP over TLS** on any PBX, SBC or trunk | Live TLS handshakes | `pq-doctor probe sips://pbx.example.com` |
| **WebRTC / SIP over secure WebSockets** | Live TLS handshakes | `pq-doctor probe wss://pbx.example.com:8089` |
| **TURN over TLS** | Live TLS handshakes | `pq-doctor probe turns://turn.example.com` |
| **Voice-AI and CCaaS APIs** (ASR, TTS, LLM, CPaaS, messaging) | Live TLS handshakes, from a list | `pq-doctor probe --file voice-ai.txt` |

Only config files are read and only handshakes are made. pq-doctor never sends a SIP message.

## Reading the media row

How SRTP keys are agreed decides whether recorded audio is safe:

| Mode | Keys agreed by | Post-quantum? |
|---|---|---|
| `media_encryption=no` / no `rtp_secure_media` | Nothing: plain RTP | No, and readable today |
| **SDES-SRTP** | Keys written **inside the SIP message** (SDP) | Exactly as PQ as **every** SIP-TLS hop that carried them |
| **DTLS-SRTP** (WebRTC) | A DTLS handshake between the endpoints | No: classical in today's browsers and PBXs |
| ZRTP | Diffie-Hellman between phones | No |

So for SDES the order of work is: get every SIP hop onto TLS 1.3 with ML-KEM, and the media follows.

## Example

```
pq-doctor · host · 9 layers checked

  + System OpenSSL           post-quantum  OpenSSL 3.5.10 offers X25519MLKEM768 by default (inferred)
  x Asterisk SIP signalling  not PQ        TLS pinned below 1.3, so no PQ is possible: transport-tls (method=tlsv1_2)
  x Asterisk media (SRTP)    not PQ        1 of 2 endpoints send RTP unencrypted (media_encryption=no)
  ...
```

`sudo pq-doctor heal` then gives the exact `pjsip.conf` lines (`method=tlsv1_3`, a `transport-tls` section, `media_encryption=sdes`) and the reload commands.

## Your provider list

[`examples/endpoints/voice-ai.txt`](https://github.com/fakiolinho/pq-doctor/blob/main/examples/endpoints/voice-ai.txt) is a starting list of public LLM, speech, CPaaS, messaging and payment APIs. Copy it, delete what you don't use, and add your SIP trunks, TURN servers, internal APIs and databases:

```bash
pq-doctor probe --file my-endpoints.txt --fix
pq-doctor probe --file my-endpoints.txt --cbom > providers.cdx.json   # inventory for auditors
```

A sample run in December 2026 found most LLM, speech and messaging APIs post-quantum, and a handful of speech, CPaaS and payment APIs still classical. One rotated between the two across runs, which usually means a load balancer with mixed backends. Re-probe providers now and then; for the ones you can't change, the plan says to ask them for a timeline.

## Configs somewhere else

Point `--config-root` at a directory that contains `etc/asterisk/`, `etc/freeswitch/` or `etc/kamailio/`, e.g. a config repository or a mounted container filesystem:

```bash
pq-doctor scan --config-root ./pbx-configs --offline
```
