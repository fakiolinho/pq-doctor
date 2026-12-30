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
    python: "python", python3: "python", node: "node", nodejs: "node", php: "php", ruby: "ruby",
    golang: "go", go: "go", openjdk: "java", "eclipse-temurin": "java", temurin: "java",
    rust: "rust", rustls: "rust", erlang: "erlang", elixir: "elixir", dart: "dart", deno: "deno",
    bun: "bun", perl: "perl", curl: "curl", postgres: "postgresql", postgresql: "postgresql",
    mysql: "mysql", mariadb: "mariadb", mongo: "mongodb", mongodb: "mongodb",
    redis: "redis", valkey: "valkey", nats: "nats", kafka: "kafka", rabbitmq: "rabbitmq",
    caddy: "caddy", haproxy: "haproxy", traefik: "traefik", envoy: "envoy",
    openssl: "openssl", alpine: "alpine", ubuntu: "ubuntu", debian: "debian",
    fedora: "fedora", rockylinux: "rocky-linux", "rocky-linux": "rocky-linux",
    rocky: "rocky-linux", centos: "centos-stream", "centos-stream": "centos-stream",
    amazonlinux: "amazon-linux", "amazon-linux": "amazon-linux",
    "opensuse/leap": "opensuse-leap", "leap": "opensuse-leap", opensuse: "opensuse-leap",
    archlinux: "arch-linux", "arch-linux": "arch-linux",
    "wolfi-base": "wolfi", "chainguard/wolfi-base": "wolfi", wolfi: "wolfi",
    "dotnet": "dotnet", "sdk": "dotnet", "gnutls": "gnutls", "openssh": "openssh",
  };
  const TEXT_ALIASES = {
    "node.js": "node", "nodejs": "node", "openjdk": "java", "java (jsse)": "java",
    "apache": "apache-httpd", "apache httpd": "apache-httpd", "httpd": "apache-httpd",
    "debian gnu/linux": "debian", "alpine linux": "alpine", "rocky linux": "rocky-linux",
    "amazon linux": "amazon-linux", "arch linux": "arch-linux", "opensuse leap": "opensuse-leap",
    "centos stream": "centos-stream", "postgres": "postgresql", "erlang/otp": "erlang",
    "rustls": "rust", ".net": "dotnet", "go": "go",
  };

  function esc(value) {
    return String(value).replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[ch]));
  }

  function versionMatch(versions, token) {
    if (!token) return versions[0];
    const clean = String(token).toLowerCase().replace(/^v/, "").replace(/p\d+$/, "");
    if (/^(latest|stable|current)$/.test(clean)) return versions[0];
    return versions.find((v) => v.version === clean || clean.startsWith(v.version + ".") || clean.startsWith(v.version + "-"))
      || versions.find((v) => clean.startsWith(v.version))
      || null;
  }

  function productForImage(repo, products) {
    const lowered = String(repo || "").toLowerCase();
    const parts = lowered.split("/");
    const candidates = [lowered, parts.slice(-2).join("/"), parts[parts.length - 1]];
    for (const candidate of candidates) {
      if (IMAGE_ALIASES[candidate]) return IMAGE_ALIASES[candidate];
      const direct = products.find((p) => p.id === candidate);
      if (direct) return direct.id;
    }
    return null;
  }

  function aliasList(products) {
    const aliases = new Map();
    for (const [alias, id] of Object.entries(TEXT_ALIASES)) aliases.set(alias, id);
    for (const [alias, id] of Object.entries(IMAGE_ALIASES)) {
      if (!aliases.has(alias) && !alias.includes("/")) aliases.set(alias, id);
    }
    for (const product of products) {
      aliases.set(product.id.replace(/-/g, " "), product.id);
      aliases.set(product.id, product.id);
      aliases.set(String(product.name).toLowerCase(), product.id);
      const base = String(product.name).split(" (")[0].trim().toLowerCase();
      if (base) aliases.set(base, product.id);
      if (product.id === "java") aliases.set("java", "java");
      if (product.id === "openssl") aliases.set("openssl", "openssl");
    }
    return [...aliases.entries()]
      .filter(([alias]) => alias && alias.length >= 2)
      .sort((a, b) => b[0].length - a[0].length);
  }

  function escapeRegex(text) {
    return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function parseInput(text, products) {
    const wanted = new Map();
    const unmatched = new Map();
    const unknownImages = new Map();
    const noteUnknownImage = (ref) => {
      const clean = String(ref || "").trim();
      if (!clean || clean === "scratch") return;
      if (!unknownImages.has(clean)) unknownImages.set(clean, true);
    };
    const add = (productId, versionToken, label, assumed = false) => {
      const product = products.find((p) => p.id === productId);
      if (!product) return false;
      const hasToken = versionToken !== null && versionToken !== undefined && String(versionToken).trim() !== "";
      const version = hasToken ? versionMatch(product.versions, versionToken) : product.versions[0];
      if (hasToken && !version) {
        const cleanToken = String(versionToken).trim();
        if (!cleanToken.includes(".") && product.versions.every((v) => String(v.version).includes("."))) {
          return false;
        }
        const name = label || (product.name + " " + cleanToken);
        if (!unmatched.has(product.id + ":" + cleanToken)) {
          unmatched.set(product.id + ":" + cleanToken, { product, token: cleanToken, label: name });
        }
        return false;
      }
      const key = product.id + "/" + version.version;
      if (!wanted.has(key)) wanted.set(key, { product, version, assumed: Boolean(assumed) });
      else if (!assumed) wanted.get(key).assumed = false;
      return true;
    };

    const firstVersion = (value) => {
      const match = String(value || "").match(/v?(\d+(?:\.\d+){0,4})/);
      return match ? match[1] : null;
    };
    const addConstraint = (productId, value, label) => {
      const token = firstVersion(value);
      if (token) add(productId, token, label);
    };
    const aliases = aliasList(products);
    const productIdByAlias = new Map(aliases);
    const versionPattern = "(?:\\s*(?:\\([^)]*\\))?\\s*(?:[:/@]|\\s+v?|\\s+version\\s+|\\s*-\\s*))?\\s*v?(\\d+(?:\\.\\d+){0,4})";
    const mentionPatterns = aliases.map(([alias, id]) => ({
      id,
      alias,
      regex: new RegExp("(?:^|[^A-Za-z0-9])" + escapeRegex(alias) + versionPattern, "gi"),
    }));

    const scanRefs = (blob) => {
      const refRegex = /(?:^|[\s"'`(\[,])((?:[a-z0-9][a-z0-9._/-]*\/)?[a-z0-9][a-z0-9._-]*):([A-Za-z0-9][A-Za-z0-9._-]*)/gi;
      let m;
      while ((m = refRegex.exec(blob)) !== null) {
        const pid = productForImage(m[1], products);
        if (pid) add(pid, m[2], m[1] + ":" + m[2]);
      }
    };

    const scanMentions = (blob) => {
      const list = Array.isArray(blob) ? blob : [blob];
      for (const raw of list) {
        if (typeof raw !== "string" || !raw) continue;
        const value = raw.replace(/^\s*[-*]\s+/, "");
        scanRefs(value);
        for (const entry of mentionPatterns) {
          entry.regex.lastIndex = 0;
          let m;
          while ((m = entry.regex.exec(value)) !== null) {
            add(entry.id, m[1], m[0].replace(/^[^A-Za-z0-9]+/, "").trim());
          }
        }
      }
    };

    const consumeFinding = (row) => {
      if (!row || typeof row !== "object") return;
      const fields = [row.asset, row.layer, row.detail];
      if (Array.isArray(row.items)) {
        for (const item of row.items) {
          if (item && typeof item === "object") fields.push(item.name, item.detail);
        }
      }
      scanMentions(fields);
      const check = String(row.check || "").toLowerCase()
        .replace(/^maybe-tls:/, "")
        .replace(/^(outbound|versions|code)-/, "");
      if (check && productIdByAlias.has(check)) {
        const pid = productIdByAlias.get(check);
        const alreadyMatched = [...wanted.values()].some((x) => x.product.id === pid)
          || [...unmatched.values()].some((x) => x.product.id === pid);
        if (!alreadyMatched) add(pid, null);
      }
      if (typeof row.id === "string" && row.id.includes(":")) {
        const token = row.id.split("/").pop().split(":")[0].toLowerCase();
        if (productIdByAlias.has(token)) {
          const pid = productIdByAlias.get(token);
          const alreadyMatched = [...wanted.values()].some((x) => x.product.id === pid)
            || [...unmatched.values()].some((x) => x.product.id === pid);
          if (!alreadyMatched) add(pid, null);
        }
      }
    };

    let jsonParsed = false;
    const trimmed = text.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(trimmed);
        jsonParsed = true;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const checkEngines = (obj, label) => {
            if (obj && obj.engines && typeof obj.engines === "object" && obj.engines.node) {
              addConstraint("node", obj.engines.node, label);
            }
          };
          if (parsed.packages && typeof parsed.packages === "object" && !Array.isArray(parsed.packages)) {
            checkEngines(parsed.packages[""], "package-lock.json engines.node");
          }
          checkEngines(parsed, "package.json engines.node");
          if (parsed.require && typeof parsed.require === "object" && parsed.require.php) {
            addConstraint("php", parsed.require.php, "composer.json require.php");
          }
          if (parsed.platform && typeof parsed.platform === "object" && parsed.platform.php) {
            addConstraint("php", parsed.platform.php, "composer.lock platform.php");
          }
        }
        const results = Array.isArray(parsed && parsed.results) ? parsed.results : [];
        for (const row of results) {
          if (row && row.key && typeof row.key === "string") {
            const parts = row.key.split("/");
            if (parts.length >= 2) add(parts[0], parts[1]);
          }
          if (row && row.id && row.version) add(row.id, row.version);
        }
        const findings = Array.isArray(parsed && parsed.findings) ? parsed.findings : [];
        for (const finding of findings) consumeFinding(finding);
        const assets = Array.isArray(parsed && parsed.assets) ? parsed.assets : [];
        for (const asset of assets) {
          if (!asset || typeof asset !== "object") continue;
          scanMentions([asset.asset, asset.hostname, asset.os]);
          if (asset.scope === "image" || asset.scope === "probe") {
            scanMentions([asset.asset]);
          }
        }
        if (parsed && (parsed.scope === "image" || parsed.scope === "probe" || parsed.scope === "docker")) {
          scanMentions([parsed.asset, parsed.hostname, parsed.os]);
        }
        if (typeof parsed === "string") scanMentions([parsed]);
        const changes = Array.isArray(parsed && parsed.changes) ? parsed.changes : [];
        for (const change of changes) {
          if (!change || typeof change !== "object") continue;
          scanMentions([change.asset, change.layer, change.id]);
          if (change.check) consumeFinding({ check: change.check, layer: change.layer, detail: change.detail });
        }
      } catch (_) {}
    }

    const lines = jsonParsed ? [] : text.split(/\r?\n/);
    if (!jsonParsed) {
      // Cargo.lock: match known crate products such as rustls.
      if (/^\s*\[\[package\]\]/m.test(text)) {
        let pkgName = "";
        for (const rawLine of lines) {
          const line = rawLine.trim();
          const nameMatch = line.match(/^name\s*=\s*"([^"]+)"/);
          if (nameMatch) pkgName = nameMatch[1];
          const versionMatchLine = line.match(/^version\s*=\s*"([^"]+)"/);
          if (versionMatchLine && pkgName) {
            const pid = productIdByAlias.get(pkgName.toLowerCase());
            if (pid === "rust" || pkgName.toLowerCase() === "rustls") {
              add("rust", versionMatchLine[1], "Cargo.lock rustls " + versionMatchLine[1]);
            }
            pkgName = "";
          }
        }
      }
      // go.mod: the go or toolchain directive names the Go runtime version.
      if (/^\s*(module|go)\s+/m.test(text)) {
        for (const rawLine of lines) {
          const goMatch = rawLine.match(/^\s*go\s+(\d+(?:\.\d+){1,3})\b/);
          if (goMatch) add("go", goMatch[1], "go.mod go " + goMatch[1]);
          const toolchain = rawLine.match(/^\s*toolchain\s+go(\d+(?:\.\d+){1,3})\b/);
          if (toolchain) add("go", toolchain[1], "go.mod toolchain go" + toolchain[1]);
        }
      }
      // requirements.txt: pinned packages whose names match a product in the index.
      for (const rawLine of lines) {
        const req = rawLine.trim().match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|~=|>=)\s*([^\s;#]+)/);
        if (req) {
          const pid = productIdByAlias.get(req[1].toLowerCase());
          if (pid) addConstraint(pid, req[2], "requirements.txt " + req[1] + req[2]);
        }
      }
      // pyproject.toml: requires-python names the Python runtime constraint.
      const requiresPython = text.match(/requires-python\s*=\s*["']([^"']+)["']/);
      if (requiresPython) addConstraint("python", requiresPython[1], "pyproject.toml requires-python");
      // Gemfile: ruby "x.y.z" names the Ruby runtime.
      const gemRuby = text.match(/^\s*ruby\s+["']([^"']+)["']/m);
      if (gemRuby) addConstraint("ruby", gemRuby[1], "Gemfile ruby");
    }
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith("#") && !/^#\s*(or|pq-doctor|example|images?)/i.test(line)) continue;
      const from = line.match(/^FROM\s+(?:--platform=\S+\s+)?([^\s@]+)(?:@\S+)?/i);
      if (from) {
        const ref = from[1];
        const lastColon = ref.lastIndexOf(":");
        const repo = lastColon > ref.lastIndexOf("/") ? ref.slice(0, lastColon) : ref;
        const tag = lastColon > ref.lastIndexOf("/") ? ref.slice(lastColon + 1) : "";
        const pid = productForImage(repo, products);
        if (pid) add(pid, tag || null, ref, !tag);
        else noteUnknownImage(ref);
        continue;
      }
      const imageField = line.match(/^(?:-\s*)?image\s*:\s*["']?([^\s"']+)["']?/i);
      if (imageField) {
        const ref = imageField[1];
        const lastColon = ref.lastIndexOf(":");
        const repo = lastColon > ref.lastIndexOf("/") ? ref.slice(0, lastColon) : ref;
        const tag = lastColon > ref.lastIndexOf("/") ? ref.slice(lastColon + 1) : "";
        const pid = productForImage(repo, products);
        if (pid) add(pid, tag || null, ref, !tag);
        else noteUnknownImage(ref);
        continue;
      }
      const imageLine = line.match(/^(?:image\s*:\s*)?["']?([a-z0-9][a-z0-9._/-]*):([A-Za-z0-9][A-Za-z0-9._-]*)["']?$/i);
      if (imageLine) {
        const pid = productForImage(imageLine[1], products);
        if (pid) add(pid, imageLine[2], line);
        else noteUnknownImage(line);
        continue;
      }
      scanRefs(line);
      scanMentions([line]);
      for (const product of products) {
        const escaped = escapeRegex(product.id);
        const pattern = new RegExp("\\b" + escaped + "\\s*[/@ ]\\s*(v?[0-9][0-9A-Za-z._-]*)", "i");
        const m = line.match(pattern);
        if (m) add(product.id, m[1]);
      }
    }
    return {
      matches: [...wanted.values()],
      jsonParsed,
      unmatched: [...unmatched.values()],
      unknownImages: [...unknownImages.keys()],
    };
  }

  function setStatus(text, isError) {
    const status = document.getElementById("stack-status");
    if (!status) return;
    status.textContent = text;
    status.classList.toggle("stack-status-error", Boolean(isError));
    if (isError) status.setAttribute("role", "alert");
    else status.removeAttribute("role");
  }

  function render(data, state) {
    const results = document.getElementById("stack-results");
    const status = document.getElementById("stack-status");
    status.classList.remove("stack-status-error");
    status.removeAttribute("role");
    const rows = state.matches;
    const unmatched = state.unmatched || [];
    const unknownImages = state.unknownImages || [];
    const unknownHtml = unknownImages.length
      ? '<p class="small muted">Not in the index or not measured: ' +
        unknownImages.map((ref) => '<code>' + esc(ref) + '</code>').join(", ") + '.</p>'
      : '';
    if (!rows.length) {
      status.textContent = (state.jsonParsed
        ? "No matching products were found in that report. Nothing was uploaded."
        : "No matching product versions were found. Try a Dockerfile FROM line, a manifest or lockfile, or product/version lines. Nothing was uploaded.")
        + (unknownImages.length ? " " + unknownImages.length + " image(s) are not in the index." : "");
      results.innerHTML = unknownHtml;
      return;
    }
    const counts = { ready: 0, after_config: 0, not_ready: 0, unknown: 0 };
    const body = rows.map(({ product, version, assumed }) => {
      const v = version || product.versions[0];
      counts[v.state] = (counts[v.state] || 0) + 1;
      const evidence = v.variants && v.variants.find((c) => c.evidence_url);
      const link = evidence ? evidence.evidence_url : v.url;
      const assumedNote = assumed ? ' <span class="small muted">assumed latest (no tag)</span>' : '';
      return '<tr><td><strong>' + esc(product.name) + '</strong></td><td><code>' + esc(v.version) +
        '</code>' + assumedNote + '</td><td><span class="stack-state state-' + esc(v.state) + '">' + SYMBOL[v.state] + ' ' +
        STATUS_LABEL[v.state] + '</span></td><td><code>' + esc(v.key_exchange || "n/a") +
        '</code></td><td><a href="' + esc(link) + '">Evidence</a></td></tr>';
    }).join("");
    status.textContent = rows.length + " matching product version(s). Parsed locally in your browser; nothing was uploaded."
      + (unknownImages.length ? " " + unknownImages.length + " image(s) are not in the index." : "");
    results.innerHTML =
      '<div class="table-wrap"><table><thead><tr><th>Product</th><th>Version</th><th>State</th><th>Key exchange</th><th>Evidence</th></tr></thead><tbody>' +
      body + '</tbody></table></div>' +
      '<p class="small muted">Summary: ' + counts.ready + ' ready · ' + counts.after_config + ' after configuration · ' +
      counts.not_ready + ' not ready · ' + counts.unknown + ' unknown.</p>' +
      (unmatched.length
        ? '<p class="small muted">Mentioned but not measured in the index: ' +
          unmatched.map((u) => esc(u.product.name + " " + u.token)).join(", ") + '.</p>'
        : "") +
      unknownHtml;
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
        if (!response.ok) throw new Error("Could not load /data/v1/index.json");
        cached = await response.json();
      }
      return cached;
    };
    const run = async () => {
      const text = String(input.value || "").trim();
      const results = document.getElementById("stack-results");
      if (!text) {
        if (results) results.innerHTML = "";
        setStatus(
          "Add a Dockerfile, image list, manifest/lockfile or pq-doctor JSON before checking your stack. Nothing was uploaded.",
          true,
        );
        input.focus();
        return;
      }
      try {
        const data = await load();
        render(data, parseInput(text, data.products || []));
      } catch (err) {
        setStatus("Could not load the index data. Please try again.", true);
      }
    };
    button.addEventListener("click", run);
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
        event.preventDefault();
        run();
      }
    });
    const loadFile = async (file) => {
      if (!file) return;
      try {
        input.value = await file.text();
        await run();
      } catch (err) {
        setStatus("Could not read that file. Choose a text or JSON file.", true);
      }
    };
    fileInput.addEventListener("change", async () => {
      await loadFile(fileInput.files && fileInput.files[0]);
    });
    const app = document.getElementById("stack-app");
    if (app) {
      app.addEventListener("dragover", (event) => {
        event.preventDefault();
        app.classList.add("is-dragover");
      });
      app.addEventListener("dragleave", () => app.classList.remove("is-dragover"));
      app.addEventListener("drop", async (event) => {
        event.preventDefault();
        app.classList.remove("is-dragover");
        const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
        if (file) await loadFile(file);
      });
    }
  }

  if (typeof window !== "undefined") {
    window.PQStack = { parseInput };
  }
  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", main);
  }
})();
