# Mobile publication attempt log (rules C6, C7)

This log records what failed and what changed. Mobile products remain
`published: false` until one Android case and one iOS case are green with full
section-B evidence and the owner's physical-device confirmation is recorded.

| # | Run / attempt | What happened | Change made |
|---|---|---|---|
| 1 | Local macOS build, 2026-12-31 | `xcodebuild -scheme MobileTests` failed: the package scheme is `MobileTests-Package`, and `PlatformTests.swift` had malformed quote escapes. No iOS runtimes were installed locally, so only `build-for-testing` could be checked. | Android harness now builds/installs its APK and instrumentation APK and selects the case's test class; iOS uses `MobileTests-Package` with `-only-testing`; Swift quotes fixed. Local `xcodebuild build-for-testing` then succeeded. |
| 2 | [run 52948511237](https://github.com/fakiolinho/pq-doctor/actions/runs/52948511237) Android API 36 google_apis | Failed before emulator boot: `sdkmanager: command not found` on the runner. The runner then correctly produced an `unknown` result (no row published). | Added an Android SDK command-line tools install step (`platform-tools`, `platforms;android-36`, `build-tools;36.0.0`, `emulator`, `adb`) and `/dev/kvm` permission. |
| 3 | [run 52949039711](https://github.com/fakiolinho/pq-doctor/actions/runs/52949039711) iOS Simulator 26 | Failed at the unauthenticated GitHub API release check (`curl (56) 403`), so checkout never ran and the follow-up step also failed. | Authenticated both release/asset API calls with `GITHUB_TOKEN`, and kept the runtime-name and tcpdump checks. |
| 4 | [run 52949039711](https://github.com/fakiolinho/pq-doctor/actions/runs/52949039711) Android API 36 google_apis | Emulator job stayed in progress on the hosted runner and was cancelled when the addendum stopped new measurements; no row was published. | SDK setup installed before boot; next attempt should inspect the boot log artifact before rerunning the matrix. |

## Remaining gate

- Android API 36 and iOS 26 emulator/simulator handshakes must be green with
  captured server-side trace, pcap, controls and v2 evidence.
- Owner must run the physical-device procedure in
  `index/harness/mobile/device/README.md` for one current Android phone and one
  current iPhone; copy the device pcap and server trace into
  `index/results/evidence/mobile-device/` and record `evidence_level: device`.
