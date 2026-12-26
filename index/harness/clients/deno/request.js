// One HTTPS GET using Deno's standard fetch and the test CA.
const url = Deno.args[0] || "https://subject:8443/cdn-cgi/trace";
const response = await fetch(url);
const body = await response.text();
if (!response.ok || !/^kex=/m.test(body)) {
  console.error(`unexpected response ${response.status}`);
  Deno.exit(1);
}
Deno.stdout.write(new TextEncoder().encode(body));
