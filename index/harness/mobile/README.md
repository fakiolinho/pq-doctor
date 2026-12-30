# Mobile harness

Android instrumented tests (Gradle), iOS XCTest targets (Swift package) and a
Flutter integration test. Each client makes one HTTPS GET to the harness trace
server, trusts the generated harness CA, captures the ClientHello through the
server trace, and prints one `PQ_INDEX_RESULT={...}` line.

No mobile verdict is published from an emulator or simulator row until the
physical-device check described in the methodology is complete.

The iOS simulator reaches the host trace server on `127.0.0.1:8443`; the
result metadata records that address, the OpenSSL version and the Xcode and
simulator runtime builds. On macOS the trace server runs natively with
Homebrew OpenSSL 3.5+ (no Docker, no `stdbuf`).
