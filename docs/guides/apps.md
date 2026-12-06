# Check a mobile app

pq-doctor can't run on a phone, but an app's package says a lot about the TLS it will speak. `pq-doctor app` reads an Android APK or AAB, an iOS IPA, or a macOS or iOS `.app` bundle on your machine, and reports which TLS stacks the app ships or relies on, whether each one can offer post-quantum key exchange (X25519MLKEM768), and what in the app holds it back: a minimum OS version that's too old, an outdated bundled library, or exceptions that allow plain HTTP.

```bash
pq-doctor app tusky.apk
```

```
pq-doctor · app · 6 layers checked

  i app com.keylesspalace.tusky (Android)  info          version 33.1 · min SDK 24 (Android 7.0) ·
                                                         target SDK 36 · 3 TLS findings: 1 partly
                                                         ready, 1 not PQ ready, 1 unknown
  ? OkHttp 5.3.2 → platform TLS            unknown       OkHttp uses the device's TLS (Conscrypt),
                                                         whose X25519MLKEM768 default comes with
                                                         Conscrypt module updates (Google Play
                                                         system updates, Android 10+): it varies by
                                                         device. The app supports Android 7.0 (API
                                                         24)+: Android 9 and older can't get
                                                         Conscrypt updates, so they connect
                                                         classically
  x bundled Conscrypt 2.5.3                not PQ ready  X25519MLKEM768 became Conscrypt's default
                                                         in conscrypt-android 2.7.0
  i Bouncy Castle                          info          Bouncy Castle classes are present. Its TLS
                                                         provider (BCJSSE) is used only if the app
                                                         installs it
  ~ Cleartext HTTP allowed                 partly ready  the app may send unencrypted HTTP, which
                                                         has no key exchange;
                                                         cleartextTrafficPermitted for onion
                                                         (res/8G.xml)
  i Network security config                info          1 domain config (res/8G.xml). Pins and
                                                         trust anchors don't limit the key exchange

  1 partly ready · 1 not PQ ready · 1 unknown · 3 info
  Add -v to list the 8 items behind 5 rows.
  tusky.apk: read 117 files (10.7 MiB).
  pq-doctor read the package locally: it extracted, ran and sent nothing.
  Live traffic from a device: `pq-doctor pcap`. The app's servers: `pq-doctor probe <host>`.
```

`-v` lists the files behind each row (which native library, which dex file). `--fix` prints the steps for each row, `--json`, `--cbom` and `--strict` work as for every command, and several packages can be read in one run.

## What it reads

**Android (APK, AAB).** APKs and AABs are ZIP files.

- `AndroidManifest.xml` (compiled binary XML in an APK, protobuf XML in an AAB): the package name, version, `minSdkVersion`, `targetSdkVersion`, `usesCleartextTraffic` and whether there's a network security config.
- The network security config, found by its root element (resource names are often obfuscated): domain configs, certificate pins, cleartext permissions and user-installed CAs. Pins and trust anchors don't affect the key exchange; cleartext permissions mean some traffic may have no encryption at all.
- Native libraries in `lib/<abi>/` (contents from one ABI, preferring `arm64-v8a`): Flutter's engine (`libflutter.so`, with its Dart version), Cronet (`libcronet.<version>.so`), a bundled OpenSSL (its version banner), Go code built with gomobile (Go build info), Conscrypt (`libconscrypt_jni.so`), and libraries pq-doctor can name but not judge: Mbed TLS, wolfSSL, GnuTLS, Unity, .NET.
- `classes*.dex`: OkHttp (and its version), the Cronet API, Conscrypt, Bouncy Castle and React Native, from class names and strings.

**Apple (IPA, `.app`).** IPAs are ZIP files with the app under `Payload/`; a `.app` is a directory (iOS: `Info.plist` at the top; macOS: `Contents/Info.plist`).

- `Info.plist` (binary or XML): bundle ID, version, platform, `MinimumOSVersion` / `LSMinimumSystemVersion`, and `NSAppTransportSecurity`.
- The main executable, framework binaries and dylibs: Secure Transport calls (`SSLHandshake`), Flutter (`Flutter.framework`), Cronet, a bundled OpenSSL, Go.

## How it decides

pq-doctor only reports PQ ready where the vendor's own sources say a version offers X25519MLKEM768 by default. Where it can't tell, the row says **unknown** and what it found.

| Stack | Post-quantum when | Source |
|---|---|---|
| Apple system TLS (URLSession, Network.framework) | iOS, iPadOS, macOS, visionOS 26+. The row is **partly ready** when the app also supports older versions: those devices connect classically. | Apple, [WWDC25 "Get ahead with quantum-secure cryptography"](https://developer.apple.com/videos/play/wwdc2025/314/) and [support.apple.com/122756](https://support.apple.com/en-us/122756) |
| Secure Transport | Never: Apple's legacy API won't support quantum-secure TLS. | Apple, WWDC25 session 314 |
| Android platform TLS (Conscrypt), used by OkHttp and HttpsURLConnection | Varies by device: Conscrypt's X25519MLKEM768 default is behind a flag in the Conscrypt module, which Android 10+ devices get through Google Play system updates. Always **unknown**: check real devices with `pcap`. | [Conscrypt source](https://github.com/google/conscrypt/blob/master/platform/src/main/java/org/conscrypt/Platform.java), [Android modular system](https://source.android.com/docs/core/ota/modular-system) |
| Bundled Conscrypt (`conscrypt-android`) | 2.7.0+ | [Conscrypt 2.7.0 release notes](https://github.com/google/conscrypt/releases/tag/2.7.0) |
| Cronet (Chromium's network stack) | M133+ on Android and iOS (before that, the PQ key exchange was off by default there). Cronet from Google Play services: **unknown**, its version depends on the device. | Chromium `net/base/features.cc` (`kPostQuantumKyber`, `kUseMLKEM`) |
| Flutter (dart:io `HttpClient`, BoringSSL) | Dart 3.13.7 / 3.14+ (Flutter 3.47.8 / 3.50+): dart:io uses BoringSSL's default groups, and BoringSSL made X25519MLKEM768 a default in July 2026. | BoringSSL commit `e748facbaa` "ssl: Support ML-KEM by default", Dart and Flutter `DEPS` |
| Go (gomobile) | Go 1.24+ | Go 1.24 release notes |
| Bundled OpenSSL | 3.5+ | OpenSSL 3.5 release notes |
| OkHttp | OkHttp has no key-exchange settings of its own: it follows the TLS provider (the platform's Conscrypt, or a bundled Conscrypt installed as the first provider). | OkHttp source (`Platform.newSSLContext`) |

**App Transport Security** exceptions that allow plain HTTP (`NSAllowsArbitraryLoads`, `NSExceptionAllowsInsecureHTTPLoads`) make that row **partly ready**: unencrypted connections have no key exchange to protect. Exceptions that only lower `NSExceptionMinimumTLSVersion` are **info**: the app still offers TLS 1.3 with ML-KEM, but a server that stops at TLS 1.2 connects classically.

## Combine it with `pcap` and `probe`

A post-quantum connection needs both ends. `app` tells you what the app can offer; the rest comes from the other commands:

- **What devices actually negotiate**: capture the phone's traffic and read it with [`pq-doctor pcap`](pcap.md). That settles the **unknown** rows (Android's platform TLS, Cronet from Google Play services, Unity, wolfSSL): the ClientHello shows whether the device offered X25519MLKEM768.
- **The app's servers**: probe its API hosts with [`pq-doctor probe`](probing.md). If the app offers ML-KEM but the server doesn't, the connection is still classical.

```bash
pq-doctor app MyApp.ipa
pq-doctor probe api.example.com cdn.example.com
pq-doctor pcap phone.pcap
```

## Limits

- It's static: it sees what the app ships, not which code paths run. A library in the package may never make a connection, and an app may load code at runtime.
- WebViews use the system browser engine (Android System WebView, WKWebView), not the app's stack: they aren't rows here.
- App Store binaries taken from a device are encrypted (FairPlay), which hides version strings: Flutter, Go and OpenSSL versions then aren't found. Read your own build (the `.ipa` you export from Xcode).
- Split APKs (`.apks`, `.xapk`) aren't read as a set: read the base and ABI APKs one by one.
- Unity, .NET, Mbed TLS, wolfSSL and GnuTLS get **unknown**: their ML-KEM status depends on how they were built and configured.

## Privacy

`pq-doctor app` reads the package on your machine. It doesn't install or run the app, doesn't extract files to disk, and sends nothing anywhere. Packages are treated as untrusted input: entry sizes and the total bytes inflated are capped (zip bombs), and malformed files give an error instead of a crash.
