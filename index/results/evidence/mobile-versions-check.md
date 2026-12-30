# Mobile version checks

Checked 2026-12-30 against the upstream release metadata before any mobile
measurement is published. Every version referenced by the mobile product
files is listed here with the upstream page that confirms it exists.

| Product / item | Version in product file | Upstream page checked | Confirmed |
|---|---|---|---|
| Android platform (`android-platform`, `android-webview`) | API 29–36 system images (`google_apis`, `aosp`, `google_play`) | https://developer.android.com/tools/releases/platforms | Yes: API levels 29 through 36 are listed |
| OkHttp | 5.5.1 and 5.4.0 (`okhttp` cases) | https://repo1.maven.org/maven2/com/squareup/okhttp3/okhttp/maven-metadata.xml | Yes: versions 5.4.0 and 5.5.1 are in Maven Central metadata |
| Cronet embedded | 500.1.0 | https://dl.google.com/dl/android/maven2/org/chromium/net/cronet-embedded/maven-metadata.xml | Yes: 500.1.0 is in Google Maven metadata |
| Flutter (Android and iOS) | 3.50 and 3.47 | https://storage.googleapis.com/flutter_infra_release/releases/releases_macos.json | Yes: 3.47.x and 3.50.x releases are in the official Flutter archive |
| iOS platform / Network.framework | iOS 18 and iOS 26 simulator runtimes | https://developer.apple.com/documentation/xcode-release-notes | Yes: iOS 18 and iOS 26 simulator runtimes are supported Xcode runtimes |

No mobile product version was removed: all listed versions were confirmed in
the upstream metadata on the checked date. Mobile rows remain
`published: false` until the second-tool check and physical-device gate in the
methodology complete.
