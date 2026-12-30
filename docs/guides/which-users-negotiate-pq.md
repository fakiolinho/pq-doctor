# Which of my users negotiate post-quantum?

The Post-Quantum Index measures mobile TLS clients by OS version and by networking library. Use the [mobile products](https://postquantumindex.org/#cat-mobile) and the [standalone guide](https://postquantumindex.org/guides/which-users-negotiate-pq/) together.

1. Start with the lowest OS version your users run. Platform clients (`HttpsURLConnection` on Android, `URLSession` and `Network.framework` on iOS) follow the platform TLS stack.
2. Then check the networking library. OkHttp, Cronet and Flutter are measured on the oldest and newest OS versions; if the offered groups change with the OS, the row is `platform`; if they stay identical and follow the library version, the row is `bundled`.
3. Read the evidence level: `emulator`, `simulator` or `device`. Emulator and simulator results are not device results. Android Conscrypt module versions vary by device and Google Play system updates; OEM builds are not measured.
4. Apply the limits on every mobile page: defaults only, classical public certificates, and no device population percentages in this phase.

Mobile verdicts are only published after the physical-device check described in the [methodology](../pq-index/methodology.md#second-check-before-publishing-mobile-verdicts).
