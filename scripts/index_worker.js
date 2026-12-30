const ORG = "postquantumindex.org";
const VIEW_PREFIX = "views:";
const MCP_DEFAULT_PROTOCOL = "2025-03-26";

const MCP_SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
};
const MCP_CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Authorization",
  "Access-Control-Expose-Headers": "MCP-Protocol-Version",
  "Access-Control-Max-Age": "86400",
};

const MCP_TOOLS = [
  {
    name: "pq_index_search",
    description:
      "Search the Post-Quantum Index for products or versions by name, category, summary text, verdict, key exchange or configuration. Returns compact matching products and versions with evidence URLs. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          minLength: 1,
          description: "Terms to search for, e.g. nginx, Java LTS, X25519MLKEM768, database, not ready.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          default: 10,
          description: "Maximum number of products to return.",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "pq_index_lookup",
    description:
      "Look up a measured product version in the Post-Quantum Index. Returns the verdict, key exchange, variant states, every measured case with evidence and signed receipt links, and related verified reports. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        product: {
          type: "string",
          minLength: 1,
          description: "Product id or name, e.g. nginx, python, PostgreSQL, Node.js.",
        },
        version: {
          type: "string",
          description: "Version line, e.g. 1.31 or 3.14; defaults to the newest measured line.",
        },
      },
      required: ["product"],
      additionalProperties: false,
    },
  },
  {
    name: "pq_index_catalog",
    description:
      "Return the full Post-Quantum Index catalog: every product with latest verdict and version lines, verified report metadata, dataset statistics and machine-readable endpoints. Optional category filter. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        category: {
          type: "string",
          description: "Optional category id, e.g. web, databases, linux, languages, crypto-libraries.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "pq_index_reports",
    description:
      "List verified Post-Quantum Index reports, or return one report with its Markdown body and metadata when slug is given. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        slug: {
          type: "string",
          description: "Optional report slug, e.g. java-26-missing-mlkem. Omit to list reports.",
        },
      },
      additionalProperties: false,
    },
  },
];

let dataCache = { at: 0, index: null, reports: null };

async function loadJsonAsset(env, url, path) {
  const response = await env.ASSETS.fetch(
    new Request(new URL(path, url.origin).toString(), { headers: { Accept: "application/json" } })
  );
  if (!response.ok) throw new Error(`could not load ${path}: HTTP ${response.status}`);
  return await response.json();
}

async function loadIndexData(env, url) {
  const now = Date.now();
  if (dataCache.index && dataCache.reports && now - dataCache.at < 60000) return dataCache;
  const [index, reports] = await Promise.all([
    loadJsonAsset(env, url, "/data/v1/index.json"),
    loadJsonAsset(env, url, "/data/reports.json").catch(() => ({ schema: "postquantumindex.reports", schema_version: "1.0", reports: [] })),
  ]);
  dataCache = { at: now, index, reports };
  return dataCache;
}

function normalizeProduct(value) {
  return String(value || "").trim().toLowerCase();
}

function findProduct(index, wanted) {
  const clean = normalizeProduct(wanted);
  const products = Array.isArray(index.products) ? index.products : [];
  return (
    products.find((p) => String(p.id || "").toLowerCase() === clean) ||
    products.find((p) => String(p.name || "").toLowerCase() === clean) ||
    products.find((p) => String(p.name || "").toLowerCase().replace(/\s+/g, " ") === clean) ||
    null
  );
}

function versionMatch(versions, token) {
  if (!token) return versions[0] || null;
  const clean = String(token).trim().toLowerCase().replace(/^v/, "");
  return (
    versions.find((v) => v.version === clean || clean.startsWith(`${v.version}.`) || clean.startsWith(`${v.version}-`)) ||
    versions.find((v) => clean.startsWith(v.version)) ||
    null
  );
}

function compactVersion(version) {
  if (!version) return null;
  return {
    version: version.version,
    lts: Boolean(version.lts),
    state: version.state,
    headline: version.headline,
    key_exchange: version.key_exchange || null,
    url: version.url,
    last_tested: version.last_tested || null,
  };
}

function reportMeta(report) {
  return {
    slug: report.slug,
    title: report.title,
    description: report.description,
    published_at: report.published_at,
    status: report.status,
    products: report.products || [],
    verification: report.verification || "",
    featured: Boolean(report.featured),
    url: report.url,
    evidence_url: report.evidence_url || null,
  };
}

function searchIndex(index, query, limit) {
  const terms = String(query || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
  const products = Array.isArray(index.products) ? index.products : [];
  const matches = [];
  for (const product of products) {
    const versions = Array.isArray(product.versions) ? product.versions : [];
    const cases = Array.isArray(product.cases) ? product.cases : [];
    const pieces = [
      product.id, product.name, product.category, product.id,
      ...versions.flatMap((v) => [v.version, v.headline, v.key_exchange, v.url, v.lts ? "lts" : ""]),
      ...cases.flatMap((c) => [c.version, c.variant, c.config, c.role, c.verdict, c.key_exchange, c.cnsa2_verdict, c.fips_verdict]),
    ];
    const haystack = pieces.filter(Boolean).join(" ").toLowerCase();
    if (!terms.every((term) => haystack.includes(term))) continue;
    let score = 10;
    const id = String(product.id || "").toLowerCase();
    const name = String(product.name || "").toLowerCase();
    if (id === terms[0] || name === terms[0]) score = 0;
    else if (id.startsWith(terms[0]) || name.startsWith(terms[0])) score = 1;
    else if (id.includes(terms[0]) || name.includes(terms[0])) score = 2;
    else if (haystack.includes(terms[0])) score = 5;
    const matchingVersions = versions
      .filter((v) => {
        const text = `${v.version} ${v.headline || ""} ${v.key_exchange || ""} ${v.url || ""} ${v.lts ? "lts" : ""}`.toLowerCase();
        const versionCases = cases.filter((c) => c.version === v.version).map((c) => `${c.variant} ${c.config} ${c.role} ${c.verdict} ${c.key_exchange} ${c.cnsa2_verdict} ${c.fips_verdict}`).join(" ");
        const full = `${text} ${versionCases}`.toLowerCase();
        return terms.every((term) => full.includes(term));
      })
      .slice(0, 8)
      .map(compactVersion);
    matches.push({
      score,
      id: product.id,
      name: product.name,
      category: product.category,
      url: product.url,
      latest_version: compactVersion(versions[0]),
      matching_versions: matchingVersions.length ? matchingVersions : versions.slice(0, 1).map(compactVersion),
    });
  }
  matches.sort((a, b) => a.score - b.score || String(a.name).localeCompare(String(b.name)));
  return {
    query: String(query),
    total: matches.length,
    products: matches.slice(0, limit).map(({ score, ...rest }) => rest),
  };
}

function lookupIndex(index, reportsPayload, productArg, versionArg) {
  const product = findProduct(index, productArg);
  if (!product) {
    const sample = (index.products || []).slice(0, 12).map((p) => p.id).join(", ");
    return {
      error: `product not found: ${productArg}. Try pq_index_search first or use a product id such as: ${sample}.`,
    };
  }
  const versions = Array.isArray(product.versions) ? product.versions : [];
  const selected = versionMatch(versions, versionArg);
  if (!selected) {
    return {
      error: `version not measured for ${product.id}: ${versionArg}. Available version lines: ${versions.map((v) => v.version).join(", ")}.`,
    };
  }
  const cases = (product.cases || [])
    .filter((c) => c.version === selected.version)
    .map((c) => ({
      key: c.key,
      role: c.role,
      config: c.config,
      variant: c.variant,
      verdict: c.verdict,
      key_exchange: c.key_exchange || null,
      evidence_level: c.evidence_level || "",
      cnsa2_verdict: c.cnsa2_verdict || "not_measured",
      fips_verdict: c.fips_verdict || "not_measured",
      evidence_url: c.url || null,
      signed_receipt_url: c.receipt_url || null,
    }));
  const relatedReports = (reportsPayload.reports || [])
    .filter((r) => (r.products || []).includes(product.id))
    .map(reportMeta);
  return {
    product: {
      id: product.id,
      name: product.name,
      category: product.category,
      url: product.url,
      summary: product.summary || "",
    },
    version: selected,
    cases,
    related_reports: relatedReports,
    source: {
      schema: index.schema,
      schema_version: index.schema_version,
      generated_at: index.generated_at,
      pq_doctor_version: index.pq_doctor_version,
      data_url: "https://postquantumindex.org/data/v1/index.json",
    },
  };
}

function catalogIndex(index, reportsPayload, category) {
  const wantedCategory = category ? String(category).trim().toLowerCase() : "";
  const products = (index.products || [])
    .filter((p) => !wantedCategory || String(p.category || "").toLowerCase() === wantedCategory)
    .map((p) => {
      const versions = Array.isArray(p.versions) ? p.versions : [];
      return {
        id: p.id,
        name: p.name,
        category: p.category,
        url: p.url,
        summary: p.summary || "",
        versions: versions.map((v) => v.version),
        latest: compactVersion(versions[0]),
      };
    });
  const caseCount = (index.products || []).reduce((sum, p) => sum + (Array.isArray(p.cases) ? p.cases.length : 0), 0);
  return {
    schema: index.schema,
    schema_version: index.schema_version,
    generated_at: index.generated_at,
    pq_doctor_version: index.pq_doctor_version,
    counts: {
      products: (index.products || []).length,
      versions: (index.products || []).reduce((sum, p) => sum + (Array.isArray(p.versions) ? p.versions.length : 0), 0),
      cases: caseCount,
      reports: (reportsPayload.reports || []).length,
    },
    endpoints: {
      overview: "https://postquantumindex.org/",
      data_v1: "https://postquantumindex.org/data/v1/index.json",
      schema: "https://postquantumindex.org/data/v1/schema.json",
      latest: "https://postquantumindex.org/data/latest.json",
      reports: "https://postquantumindex.org/data/reports.json",
      notices: "https://postquantumindex.org/data/notices.json",
      usage: "https://postquantumindex.org/data/usage.json",
      snapshot: "https://postquantumindex.org/data/signed/snapshot.json",
      llms: "https://postquantumindex.org/llms.txt",
      llms_full: "https://postquantumindex.org/llms-full.txt",
      sitemap: "https://postquantumindex.org/sitemap.xml",
      mcp: "https://postquantumindex.org/mcp",
    },
    tools: MCP_TOOLS.map((tool) => tool.name),
    products,
    reports: (reportsPayload.reports || []).map(reportMeta),
  };
}

function reportsFor(reportsPayload, slug) {
  if (!slug) {
    return {
      schema: reportsPayload.schema,
      schema_version: reportsPayload.schema_version,
      reports: (reportsPayload.reports || []).map(reportMeta),
    };
  }
  const wanted = String(slug).trim().toLowerCase();
  const report = (reportsPayload.reports || []).find((r) => String(r.slug || "").toLowerCase() === wanted);
  if (!report) {
    return {
      error: `report not found: ${slug}. Available reports: ${(reportsPayload.reports || []).map((r) => r.slug).join(", ")}.`,
    };
  }
  return report;
}

function mcpToolResult(value, isError = false) {
  return {
    content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }],
    isError,
  };
}

async function callMcpTool(params, env, url) {
  const name = params && typeof params.name === "string" ? params.name : "";
  if (!name) return { rpcError: { code: -32602, message: "tools/call needs a tool name" } };
  const args = params && params.arguments && typeof params.arguments === "object" ? params.arguments : {};
  if (params && params.arguments !== undefined && (typeof params.arguments !== "object" || params.arguments === null || Array.isArray(params.arguments))) {
    return { rpcError: { code: -32602, message: "tools/call arguments must be an object" } };
  }
  if (!MCP_TOOLS.some((tool) => tool.name === name)) {
    return { rpcError: { code: -32602, message: `unknown tool: ${name}` } };
  }
  try {
    const data = await loadIndexData(env, url);
    if (name === "pq_index_search") {
      if (typeof args.query !== "string" || !args.query.trim()) {
        return { rpcError: { code: -32602, message: "pq_index_search needs a non-empty query string" } };
      }
      const limit = Number.isInteger(args.limit) ? Math.min(50, Math.max(1, args.limit)) : 10;
      return { result: mcpToolResult(searchIndex(data.index, args.query, limit)) };
    }
    if (name === "pq_index_lookup") {
      if (typeof args.product !== "string" || !args.product.trim()) {
        return { rpcError: { code: -32602, message: "pq_index_lookup needs a product string" } };
      }
      const out = lookupIndex(data.index, data.reports, args.product, args.version);
      return { result: out.error ? mcpToolResult(out.error, true) : mcpToolResult(out) };
    }
    if (name === "pq_index_catalog") {
      const out = catalogIndex(data.index, data.reports, args.category);
      return { result: mcpToolResult(out) };
    }
    if (name === "pq_index_reports") {
      const out = reportsFor(data.reports, args.slug);
      return { result: out.error ? mcpToolResult(out.error, true) : mcpToolResult(out) };
    }
    return { rpcError: { code: -32602, message: `unknown tool: ${name}` } };
  } catch (error) {
    return { result: mcpToolResult(`MCP tool failed: ${error && error.message ? error.message : String(error)}`, true) };
  }
}

async function handleMcp(request, env, url) {
  const baseHeaders = { ...MCP_CORS_HEADERS, ...MCP_SECURITY_HEADERS, "Cache-Control": "no-store" };
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: baseHeaders });
  }
  if (request.method === "GET") {
    return new Response(
      JSON.stringify({
        name: "postquantum-index",
        description: "Post-Quantum Index MCP endpoint. Send JSON-RPC 2.0 POST requests.",
        transport: "streamable-http",
        tools: MCP_TOOLS.map((tool) => tool.name),
      }),
      {
        status: 405,
        headers: { ...baseHeaders, "Content-Type": "application/json; charset=utf-8", Allow: "POST, OPTIONS" },
      }
    );
  }
  if (request.method !== "POST") {
    return new Response(JSON.stringify({ error: "method not allowed" }), {
      status: 405,
      headers: { ...baseHeaders, "Content-Type": "application/json; charset=utf-8", Allow: "POST, OPTIONS" },
    });
  }
  const text = await request.text();
  if (text.length > 1000000) {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "request too large" } }), {
      status: 413,
      headers: { ...baseHeaders, "Content-Type": "application/json; charset=utf-8" },
    });
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch (error) {
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }),
      { status: 400, headers: { ...baseHeaders, "Content-Type": "application/json; charset=utf-8" } }
    );
  }
  if (Array.isArray(body) || !body || typeof body !== "object" || typeof body.method !== "string") {
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: body && body.id !== undefined ? body.id : null, error: { code: -32600, message: "invalid request" } }),
      { status: 400, headers: { ...baseHeaders, "Content-Type": "application/json; charset=utf-8" } }
    );
  }
  const id = body.id;
  if (id === undefined || id === null) {
    // Notifications (notifications/initialized, cancelled, ...) need no response body.
    return new Response(null, { status: 202, headers: baseHeaders });
  }
  const params = body.params && typeof body.params === "object" ? body.params : {};
  let response;
  const protocol = typeof params.protocolVersion === "string" && params.protocolVersion ? params.protocolVersion : MCP_DEFAULT_PROTOCOL;
  if (body.method === "initialize") {
    response = {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: protocol,
        capabilities: { tools: { listChanged: false } },
        serverInfo: {
          name: "postquantum-index",
          title: "Post-Quantum Index",
          version: "1.0.0",
          websiteUrl: "https://postquantumindex.org/",
        },
        instructions:
          "Post-Quantum Index publishes measured post-quantum key-exchange readiness for software versions with raw pq-doctor evidence and signed receipts. Use pq_index_search to discover products, pq_index_lookup for an exact verdict and evidence/receipt links, pq_index_catalog for the complete catalog and endpoints, and pq_index_reports for verified findings. All tools are read-only.",
      },
    };
  } else if (body.method === "ping") {
    response = { jsonrpc: "2.0", id, result: {} };
  } else if (body.method === "tools/list") {
    response = { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  } else if (body.method === "tools/call") {
    const called = await callMcpTool(params, env, url);
    response = called.rpcError
      ? { jsonrpc: "2.0", id, error: called.rpcError }
      : { jsonrpc: "2.0", id, result: called.result };
  } else if (body.method === "resources/list") {
    response = { jsonrpc: "2.0", id, result: { resources: [], resourceTemplates: [] } };
  } else if (body.method === "prompts/list") {
    response = { jsonrpc: "2.0", id, result: { prompts: [] } };
  } else if (body.method === "logging/setLevel") {
    response = { jsonrpc: "2.0", id, result: {} };
  } else {
    response = { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${body.method}` } };
  }
  return new Response(JSON.stringify(response), {
    status: 200,
    headers: {
      ...baseHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "MCP-Protocol-Version": protocol,
    },
  });
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/view" && request.method === "POST") {
    if (!env.PQ_INDEX_VIEWS) return Response.json({ ok: false }, { status: 503 });
    let body = null;
    try {
      body = await request.json();
    } catch (e) {
      return Response.json({ ok: false, error: "invalid json" }, { status: 400 });
    }
    const product = String((body && body.product) || "").toLowerCase();
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(product)) {
      return Response.json({ ok: false, error: "invalid product" }, { status: 400 });
    }
    const key = VIEW_PREFIX + product;
    const current = parseInt((await env.PQ_INDEX_VIEWS.get(key)) || "0", 10) || 0;
    const next = current + 1;
    await env.PQ_INDEX_VIEWS.put(key, String(next));
    return Response.json({ ok: true, product, views: next }, {
      headers: { "Cache-Control": "no-store" },
    });
  }
  if (url.pathname === "/api/most-viewed" && request.method === "GET") {
    if (!env.PQ_INDEX_VIEWS) {
      return Response.json({ products: [] }, { headers: { "Cache-Control": "no-store" } });
    }
    const listed = await env.PQ_INDEX_VIEWS.list({ prefix: VIEW_PREFIX, limit: 1000 });
    const rows = await Promise.all(
      (listed.keys || []).map(async (item) => ({
        id: item.name.slice(VIEW_PREFIX.length),
        views: parseInt((await env.PQ_INDEX_VIEWS.get(item.name)) || "0", 10) || 0,
      }))
    );
    rows.sort((a, b) => b.views - a.views || a.id.localeCompare(b.id));
    return Response.json({ products: rows.slice(0, 50) }, {
      headers: { "Cache-Control": "public, max-age=300" },
    });
  }
  if (url.pathname.startsWith("/api/")) {
    return Response.json({ error: "not found" }, { status: 404 });
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const legacyPrefix = "/pq-index";
    if (
      url.hostname === "postquantumindex.com" ||
      url.hostname === "www.postquantumindex.com" ||
      url.hostname === `www.${ORG}`
    ) {
      url.protocol = "https:";
      url.hostname = ORG;
      if (url.pathname === legacyPrefix || url.pathname.startsWith(`${legacyPrefix}/`)) {
        url.pathname = url.pathname.slice(legacyPrefix.length) || "/";
      }
      return Response.redirect(url.toString(), 301);
    }
    if (url.pathname === legacyPrefix || url.pathname === `${legacyPrefix}/`) {
      url.pathname = "/";
      return Response.redirect(url.toString(), 301);
    }
    const rollingAliases = {
      "/arch-linux/latest/": "/arch-linux/rolling/",
      "/wolfi/latest/": "/wolfi/rolling/",
    };
    for (const [from, to] of Object.entries(rollingAliases)) {
      if (url.pathname === from.slice(0, -1) || url.pathname === from) {
        url.pathname = to;
        return Response.redirect(url.toString(), 301);
      }
    }
    if (url.pathname.startsWith(`${legacyPrefix}/`)) {
      url.pathname = url.pathname.slice(legacyPrefix.length);
      return Response.redirect(url.toString(), 301);
    }
    if (url.pathname === "/mcp" || url.pathname === "/mcp/") {
      return handleMcp(request, env, url);
    }
    if (url.pathname.startsWith("/api/")) {
      const apiResponse = await handleApi(request, env, url);
      if (apiResponse) return apiResponse;
    }
    const response = await env.ASSETS.fetch(request);
    const contentType = response.headers.get("content-type") || "";
    const headers = new Headers(response.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    if (
      url.pathname.startsWith("/data/") ||
      ["/llms.txt", "/llms-full.txt", "/robots.txt", "/sitemap.xml", "/manifest.webmanifest", "/mcp.json", "/.well-known/security.txt"].includes(url.pathname)
    ) {
      headers.set("Access-Control-Allow-Origin", "*");
    }
    if (contentType.includes("text/html")) {
      headers.set("Cache-Control", "no-cache");
      headers.append("Link", '<https://postquantumindex.org/llms.txt>; rel="llms"; type="text/plain"');
      headers.append("Link", '<https://postquantumindex.org/data/v1/index.json>; rel="alternate"; type="application/json"');
      headers.append("Link", '<https://postquantumindex.org/mcp>; rel="describedby"; type="application/json"');
    } else if (url.pathname === "/llms.txt" || url.pathname === "/llms-full.txt") {
      headers.set("Cache-Control", "public, max-age=3600");
    }
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  },
};
