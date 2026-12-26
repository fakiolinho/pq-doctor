// One HTTPS GET using Bun's standard fetch and the test CA.
const url = process.argv[2] || "https://subject:8443/cdn-cgi/trace";
const response = await fetch(url);
const body = await response.text();
if (!response.ok || !/^kex=/m.test(body)) {
  console.error(`unexpected response ${response.status}`);
  process.exit(1);
}
process.stdout.write(body);
