// One HTTPS GET using Bun's standard fetch and the test CA.
const url = process.argv[2] || "https://subject:8443/cdn-cgi/trace";
const tls = {};
if (process.env.PQ_INDEX_CA) {
  tls.ca = await Bun.file(process.env.PQ_INDEX_CA).text();
}
if (process.env.PQ_CLIENT_CERT && process.env.PQ_CLIENT_KEY) {
  tls.cert = await Bun.file(process.env.PQ_CLIENT_CERT).text();
  tls.key = await Bun.file(process.env.PQ_CLIENT_KEY).text();
}
const options = Object.keys(tls).length ? { tls } : {};
const response = await fetch(url, options);
const body = await response.text();
if (!response.ok || !/^kex=/m.test(body)) {
  console.error(`unexpected response ${response.status}`);
  process.exit(1);
}
process.stdout.write(body);
