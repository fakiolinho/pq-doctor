(function () {
  const STATUS_LABEL = {
    ready: "PQ ready by default",
    after_config: "PQ ready after configuration",
    not_ready: "Not PQ ready",
    unknown: "Unknown",
  };
  const SYMBOL = { ready: "✓", after_config: "◐", not_ready: "✕", unknown: "?" };
  const IMAGE_ALIASES = {
    nginx: "nginx", httpd: "apache-httpd", apache: "apache-httpd",
    python: "python", python3: "python", node: "node", php: "php", ruby: "ruby",
    golang: "go", go: "go", openjdk: "java", "eclipse-temurin": "java", temurin: "java",
    rust: "rust", erlang: "erlang", elixir: "elixir", dart: "dart", deno: "deno",
    bun: "bun", perl: "perl", curl: "curl", postgres: "postgresql", postgresql: "postgresql",
    mysql: "mysql", mariadb: "mariadb", mongo: "mongodb", mongodb: "mongodb",
    redis: "redis", valkey: "valkey", nats: "nats", kafka: "kafka", rabbitmq: "rabbitmq",
    caddy: "caddy", haproxy: "haproxy", traefik: "traefik", envoy: "envoy",
    openssl: "openssl", alpine: "alpine", ubuntu: "ubuntu", debian: "debian",
    fedora: "fedora", rockylinux: "rocky-linux", "rocky-linux": "rocky-linux",
    centos: "centos-stream", amazonlinux: "amazon-linux", "amazon-linux": "amazon-linux",
    "opensuse/leap": "opensuse-leap", "leap": "opensuse-leap", archlinux: "arch-linux",
    "wolfi-base": "wolfi", "chainguard/wolfi-base": "wolfi", "dotnet": "dotnet",
    "sdk": "dotnet", "gnutls": "gnutls", "openssh": "openssh",
  };

  function versionMatch(versions, token) {
    if (!token) return versions[0];
    const clean = String(token).toLowerCase().replace(/^v/, "");
    return versions.find((v) => v.version === clean || clean.startsWith(v.version + ".") || clean.startsWith(v.version + "-"))
      || versions.find((v) => v.version.startsWith(clean))
      || null;
  }

  function productForImage(repo) {
    const parts = repo.toLowerCase().split("/");
    const candidates = [repo.toLowerCase(), parts.slice(-2).join("/"), parts[parts.length - 1]];
    for (const candidate of candidates) {
      if (IMAGE_ALIASES[candidate]) return IMAGE_ALIASES[candidate];
    }
    return null;
  }

  function parseInput(text, products) {
    const wanted = new Map();
    const add = (productId, versionToken) => {
      const product = products.find((p) => p.id === productId);
      if (!product) return;
      const version = versionMatch(product.versions, versionToken);
      const key = product.id + "/" + (version ? version.version : "latest");
      if (!wanted.has(key)) wanted.set(key, { product, version });
    };
    let jsonParsed = false;
    const trimmed = text.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(trimmed);
        jsonParsed = true;
        const results = Array.isArray(parsed && parsed.results) ? parsed.results : [];
        for (const row of results) {
          if (row && row.key && typeof row.key === "string") {
            const parts = row.key.split("/");
            if (parts.length >= 2) add(parts[0], parts[1]);
          }
          if (row && row.id && row.version) add(row.id, row.version);
        }
        const findings = Array.isArray(parsed && parsed.findings) ? parsed.findings : [];
        for (const finding of findings) {
          const id = finding && (finding.check || finding.id);
          if (typeof id === "string" && id.includes(":")) {
            const token = id.split(":")[0];
            if (IMAGE_ALIASES[token]) add(IMAGE_ALIASES[token], null);
          }
        }
      } catch (_) {}
    }
    const lines = text.split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      const from = line.match(/^FROM\s+(?:--platform=\S+\s+)?([^\s@]+)(?:@\S+)?/i);
      if (from) {
        const ref = from[1];
        const lastColon = ref.lastIndexOf(":");
        const repo = lastColon > ref.lastIndexOf("/") ? ref.slice(0, lastColon) : ref;
        const tag = lastColon > ref.lastIndexOf("/") ? ref.slice(lastColon + 1) : "";
        const pid = productForImage(repo);
        if (pid) add(pid, tag || null);
        continue;
      }
      const refMatch = line.match(/(?:^|\s)([a-z0-9][a-z0-9._/-]*):([0-9][A-Za-z0-9._-]*)/i);
      if (refMatch) {
        const pid = productForImage(refMatch[1]) || (products.find((p) => p.id === refMatch[1].toLowerCase()) || {}).id;
        if (pid) { add(pid, refMatch[2]); continue; }
      }
      for (const product of products) {
        const escaped = product.id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const pattern = new RegExp("\\b" + escaped + "\\s*[/@ ]\\s*(v?[0-9][0-9A-Za-z._-]*)?", "i");
        const m = line.match(pattern);
        if (m) add(product.id, m[1] || null);
      }
      if (jsonParsed) {
        const keyMatch = line.match(/"key"\s*:\s*"([a-z0-9-]+)\/([^"]+)"/);
        if (keyMatch) add(keyMatch[1], keyMatch[2].split("/")[0]);
      }
    }
    return { matches: [...wanted.values()], jsonParsed };
  }

  function render(data, state) {
    const results = document.getElementById("stack-results");
    const status = document.getElementById("stack-status");
    const rows = state.matches;
    if (!rows.length) {
      status.textContent = state.jsonParsed
        ? "No matching products were found in that report. Nothing was uploaded."
        : "No matching product versions were found. Try a Dockerfile FROM line or product/version lines. Nothing was uploaded.";
      results.innerHTML = "";
      return;
    }
    const counts = { ready: 0, after_config: 0, not_ready: 0, unknown: 0 };
    const body = rows.map(({ product, version }) => {
      const v = version || product.versions[0];
      counts[v.state] = (counts[v.state] || 0) + 1;
      const evidence = v.variants && v.variants.find((c) => c.evidence_url);
      const link = evidence ? evidence.evidence_url : v.url;
      return '<tr><td><strong>' + product.name + '</strong></td><td><code>' + v.version +
        '</code></td><td><span class="stack-state state-' + v.state + '">' + SYMBOL[v.state] + ' ' +
        STATUS_LABEL[v.state] + '</span></td><td><code>' + (v.key_exchange || "n/a") +
        '</code></td><td><a href="' + link + '">Evidence</a></td></tr>';
    }).join("");
    status.textContent = rows.length + " matching product version(s). Parsed locally in your browser; nothing was uploaded.";
    results.innerHTML =
      '<div class="table-wrap"><table><thead><tr><th>Product</th><th>Version</th><th>State</th><th>Key exchange</th><th>Evidence</th></tr></thead><tbody>' +
      body + '</tbody></table></div>' +
      '<p class="small muted">Summary: ' + counts.ready + ' ready · ' + counts.after_config + ' after configuration · ' +
      counts.not_ready + ' not ready · ' + counts.unknown + ' unknown.</p>';
  }

  async function main() {
    const input = document.getElementById("stack-input");
    const button = document.getElementById("stack-check");
    const fileInput = document.getElementById("stack-file");
    if (!input || !button) return;
    let cached = null;
    const load = async () => {
      if (!cached) {
        const response = await fetch("/data/v1/index.json");
        cached = await response.json();
      }
      return cached;
    };
    const run = async () => {
      const data = await load();
      render(data, parseInput(input.value, data.products || []));
    };
    button.addEventListener("click", run);
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      input.value = await file.text();
      run();
    });
  }
  document.addEventListener("DOMContentLoaded", main);
})();
