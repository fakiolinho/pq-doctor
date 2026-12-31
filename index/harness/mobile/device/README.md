# Mobile device confirmation (rules C7-C8)

The category is published only after one physical Android device and one physical
iPhone, each on a current OS version, reproduce the emulator and simulator result
for the platform client. The server-side capture is the evidence; an app report
alone is not evidence.

## Reference server (run by the owner)

The reference server MUST be an OpenSSL 3.5+ `s_server` with the harness CA and
leaf certificate, `-tls1_3 -WWW -msg -trace`, plus a server-side packet capture.

```sh
mkdir -p /tmp/pq-device/www/cdn-cgi
printf 'kex=device\n' > /tmp/pq-device/www/cdn-cgi/trace
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=PQ Index Device CA' \
  -keyout /tmp/pq-device/ca.key -out /tmp/pq-device/ca.crt
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=pq-index-device' \
  -keyout /tmp/pq-device/leaf.key -out /tmp/pq-device/leaf.csr
printf 'subjectAltName=DNS:pq-index-device,IP:192.168.1.50\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > /tmp/pq-device/leaf.ext
openssl x509 -req -in /tmp/pq-device/leaf.csr -CA /tmp/pq-device/ca.crt \
  -CAkey /tmp/pq-device/ca.key -CAcreateserial -days 2 \
  -extfile /tmp/pq-device/leaf.ext -out /tmp/pq-device/leaf.crt
# replace 192.168.1.50 with this computer's LAN address in leaf.ext first
sudo tcpdump -i any -s 0 -w /tmp/pq-device/device.pcap tcp port 8443 &
cd /tmp/pq-device/www && openssl s_server -accept 8443 \
  -cert /tmp/pq-device/leaf.crt -key /tmp/pq-device/leaf.key \
  -tls1_3 -WWW -msg -trace 2>&1 | tee /tmp/pq-device/server-trace.log
```

The app connects to `https://192.168.1.50:8443/cdn-cgi/trace` (the address the
device used is recorded in the log and in `server_address`).

## Trust the debug CA (C4)

- **Android:** copy `ca.crt` to `app/src/main/res/raw/harness_ca.pem` in the
  device app before building, then install the debug APK. The app uses a debug
  network security config trusting only the harness CA plus system roots.
- **iOS:** AirDrop or serve `ca.crt`, install the profile, then enable full trust
  in Settings → General → About → Certificate Trust Settings. The app uses the
  system trust store for the reference host.

## Android app

Source: `index/harness/mobile/device/android/app/src/main/java/org/postquantumindex/device/DeviceProbeActivity.java`.
Build from the existing Android harness project by adding that activity, or
create a debug app with the same package and network security config. Run:

```sh
adb install -r app-debug.apk
adb shell am start -n org.postquantumindex.device/.DeviceProbeActivity \
  --es url https://192.168.1.50:8443/cdn-cgi/trace
```

Record the phone model and current Android release (`adb shell getprop
ro.build.version.release`), then copy `device.pcap`, `server-trace.log`, and the
app output into `index/results/evidence/mobile-device/`.

## iPhone app

Source: `index/harness/mobile/device/ios/PQIndexDevice/DeviceProbeApp.swift`.
Create an iOS App target in Xcode, add that file, set the bundle identifier and
your signing team, and run on the connected iPhone. Pass the URL in the scheme
launch argument `-PQ_INDEX_URL https://192.168.1.50:8443/cdn-cgi/trace`.
Record the iPhone model and iOS version, then copy `device.pcap`,
`server-trace.log`, and the app output into
`index/results/evidence/mobile-device/`.

## Recording the result

Only mark a result `evidence_level: "device"` when the server-side trace and
pcap show the ClientHello and selected group for that physical device and the
device model/OS are recorded. If device and emulator/simulator disagree, keep
that platform's emulator rows unpublished and write the difference up (C8).
