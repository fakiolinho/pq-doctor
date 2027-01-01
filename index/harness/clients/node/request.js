// One HTTPS GET using Node's standard library and the test CA.
// Run with NODE_EXTRA_CA_CERTS pointing at the generated certificate.
const fs = require("fs");
const https = require("https");
const url = new URL(process.argv[2] || "https://subject:8443/cdn-cgi/trace");
const options = {
  hostname: url.hostname,
  port: url.port || 443,
  path: url.pathname + url.search,
};
if (process.env.PQ_CLIENT_CERT && process.env.PQ_CLIENT_KEY) {
  options.cert = fs.readFileSync(process.env.PQ_CLIENT_CERT);
  options.key = fs.readFileSync(process.env.PQ_CLIENT_KEY);
}
const req = https.get(options, (res) => {
  let body = "";
  res.setEncoding("utf8");
  res.on("data", (chunk) => (body += chunk));
  res.on("end", () => {
    if (res.statusCode !== 200 || !/^kex=/m.test(body)) {
      console.error(`unexpected response ${res.statusCode}`);
      process.exit(1);
    }
    process.stdout.write(body);
  });
});
req.on("error", (err) => {
  console.error(err.message);
  process.exit(1);
});
