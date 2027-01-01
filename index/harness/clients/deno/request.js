// One HTTPS GET using Deno's standard fetch and the test CA.
// When a client certificate is requested (PQ_CLIENT_CERT/PQ_CLIENT_KEY), use
// Deno.connectTls with the ML-DSA client certificate instead of fetch.
const url = Deno.args[0] || "https://subject:8443/cdn-cgi/trace";
let certPath;
let keyPath;
try {
  certPath = Deno.env.get("PQ_CLIENT_CERT");
  keyPath = Deno.env.get("PQ_CLIENT_KEY");
} catch (_) {
  certPath = undefined;
  keyPath = undefined;
}
if (certPath && keyPath) {
  const parsed = new URL(url);
  const caPath = Deno.env.get("PQ_INDEX_CA") || "/harness/tls/tls.crt";
  const caCert = await Deno.readTextFile(caPath);
  const cert = await Deno.readTextFile(certPath);
  const key = await Deno.readTextFile(keyPath);
  const conn = await Deno.connectTls({
    hostname: parsed.hostname,
    port: parsed.port ? Number(parsed.port) : 443,
    caCerts: [caCert],
    cert,
    key,
  });
  try {
    const encoder = new TextEncoder();
    const path = (parsed.pathname || "/") + (parsed.search || "");
    await conn.write(encoder.encode(
      `GET ${path} HTTP/1.1\r\nHost: ${parsed.hostname}\r\nConnection: close\r\n\r\n`,
    ));
    const decoder = new TextDecoder();
    let text = "";
    const buf = new Uint8Array(4096);
    while (true) {
      const n = await conn.read(buf);
      if (n === null) break;
      text += decoder.decode(buf.subarray(0, n), { stream: true });
    }
    const sep = text.indexOf("\r\n\r\n");
    const body = sep >= 0 ? text.slice(sep + 4) : text;
    if (!/^kex=/m.test(body)) {
      console.error("unexpected response");
      Deno.exit(1);
    }
    Deno.stdout.write(encoder.encode(body));
  } finally {
    try { conn.close(); } catch (_) {}
  }
} else {
  const response = await fetch(url);
  const body = await response.text();
  if (!response.ok || !/^kex=/m.test(body)) {
    console.error(`unexpected response ${response.status}`);
    Deno.exit(1);
  }
  Deno.stdout.write(new TextEncoder().encode(body));
}
