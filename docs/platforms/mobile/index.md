# Mobile apps and devices

pq-doctor can't run on a phone, a smart TV, a games console, an IoT sensor or a payment terminal. It doesn't need to. It checks them from your own machine, three ways:

| Question | Run | Guide |
|---|---|---|
| What TLS does this app ship, and can it offer ML-KEM? | `pq-doctor app MyApp.apk` (or `.aab`, `.ipa`, `.app`) | [Check a mobile app](../../guides/apps.md) |
| What did this device actually negotiate? | `pq-doctor pcap capture.pcap` | [Check any device from a packet capture](../../guides/pcap.md) |
| Do the servers it talks to accept ML-KEM? | `pq-doctor probe api.example.com` | [Probe endpoints](../../guides/probing.md) |

A post-quantum connection needs both ends, so you usually want more than one:

- **You build the app.** Start with `app` on your own build: it reads the package locally and reports each TLS stack (Apple's system TLS against the minimum OS, Android's platform TLS, OkHttp, Cronet, Flutter, a bundled OpenSSL, Go) and what holds it back. Then `probe` your API hosts.
- **You run the device, not its software** (a TV, a sensor, a terminal, a phone you don't develop for). Capture its traffic while it connects and read the capture with `pcap`. Each connection gets a verdict, and pq-doctor says whether the device or the server held it back.
- **`app` says unknown.** Android's platform TLS, Cronet from Google Play services and some libraries depend on the device, not the package. A capture from a real device settles it.

```bash
pq-doctor app MyApp.ipa
pq-doctor probe api.example.com cdn.example.com
pq-doctor pcap phone.pcap
```

Nothing is installed on the device. `app` extracts and runs nothing; `pcap` only reads the handshakes from the file. Neither sends anything anywhere.
