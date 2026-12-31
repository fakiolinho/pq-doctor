//! OpenAPI 3.1 document generated from the Rust response types (utoipa),
//! with examples taken from real captured handshakes under lab/examples/.

use std::sync::OnceLock;

use serde_json::{json, Value};
use utoipa::OpenApi;

use crate::api::*;
use crate::shared;

const EX_HANDSHAKE_BASE: &str = include_str!("../examples/handshake/base.json");
const EX_HANDSHAKE_HELLO: &str = include_str!("../examples/handshake/hello.json");
const EX_HANDSHAKE_PQ_ONLY: &str = include_str!("../examples/handshake/pq-only.json");
const EX_HANDSHAKE_CLASSICAL: &str = include_str!("../examples/handshake/classical.json");
const EX_HANDSHAKE_MLDSA44: &str = include_str!("../examples/handshake/mldsa44.json");
const EX_HANDSHAKE_MLDSA65: &str = include_str!("../examples/handshake/mldsa65.json");
const EX_HANDSHAKE_MLDSA87: &str = include_str!("../examples/handshake/mldsa87.json");
const EX_HANDSHAKE_MIXED: &str = include_str!("../examples/handshake/mixed.json");
const EX_READYZ: &str = include_str!("../examples/responses/readyz.json");
const EX_READYZ_503: &str = include_str!("../examples/responses/readyz-503.json");
const EX_VERSION: &str = include_str!("../examples/responses/version.json");
const EX_STATUS: &str = include_str!("../examples/responses/status.json");
const EX_ROOTS: &str = include_str!("../examples/responses/roots.json");
const EX_ERROR: &str = include_str!("../examples/responses/error.json");
const EX_HEALTHZ: &str = include_str!("../examples/responses/healthz.txt");

fn hostname_markdown_table() -> String {
    let mut out = String::from(
        "| Hostname | Certificate | Groups | Purpose | Checks |\n|---|---|---|---|---|\n",
    );
    for h in &shared::shared().hostnames {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} |\n",
            h.hostname,
            h.certificate,
            h.groups.join(", "),
            h.purpose,
            h.checks.join(", ")
        ));
    }
    out
}

#[utoipa::path(
    get,
    path = "/",
    summary = "Handshake JSON, or the landing page on the base hostname",
    description = "On every non-base hostname this is the handshake JSON. On lab.postquantumindex.org it is the landing HTML page.",
    responses(
        (status = 200, description = "Handshake JSON, or HTML on the base hostname", body = HandshakeJson, content_type = "application/json"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_root() {}

#[utoipa::path(
    get,
    path = "/hello.json",
    summary = "The handshake JSON",
    responses(
        (status = 200, description = "Handshake JSON for this connection", body = HandshakeJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_hello_json() {}

#[utoipa::path(
    get,
    path = "/healthz",
    summary = "Liveness",
    responses(
        (status = 200, description = "ok, no checks", body = String, content_type = "text/plain"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_healthz() {}

#[utoipa::path(
    get,
    path = "/readyz",
    summary = "Readiness",
    responses(
        (status = 200, description = "Every check passed", body = ReadyJson),
        (status = 503, description = "At least one check failed", body = ReadyJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_readyz() {}

#[utoipa::path(
    get,
    path = "/version",
    summary = "Service version, commit, build time, TLS library and OS",
    responses(
        (status = 200, description = "Version information", body = VersionJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_version() {}

#[utoipa::path(
    get,
    path = "/docs",
    summary = "Redoc, rendered from /openapi.json using embedded files only (base hostname only)",
    responses(
        (status = 200, description = "HTML documentation", body = String, content_type = "text/html"),
        (status = 404, description = "Not found on other hostnames", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_docs() {}

#[utoipa::path(
    get,
    path = "/openapi.json",
    summary = "OpenAPI 3.1 description (base hostname only)",
    responses(
        (status = 200, description = "OpenAPI 3.1 document", body = serde_json::Value),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_openapi() {}

#[utoipa::path(
    get,
    path = "/postman.json",
    summary = "Postman collection v2.1 generated from the OpenAPI document (base hostname only)",
    responses(
        (status = 200, description = "Postman collection v2.1", body = serde_json::Value),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_postman() {}

#[utoipa::path(
    get,
    path = "/status",
    summary = "State of all endpoints, last self-probe time and certificate expiry (base hostname only)",
    responses(
        (status = 200, description = "Endpoint status", body = StatusJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_status() {}

#[utoipa::path(
    get,
    path = "/roots/",
    summary = "Test CA roots, PEM and fingerprints (base hostname only)",
    responses(
        (status = 200, description = "Test CA roots", body = RootsJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_roots() {}

#[utoipa::path(
    get,
    path = "/privacy.txt",
    summary = "What is and is not stored (base hostname only)",
    responses(
        (status = 200, description = "Privacy statement", body = String, content_type = "text/plain"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_privacy() {}

#[utoipa::path(
    get,
    path = "/changelog",
    summary = "Behaviour changes, newest first (base hostname only)",
    responses(
        (status = 200, description = "Changelog", body = String, content_type = "text/plain"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_changelog() {}

#[utoipa::path(
    get,
    path = "/.well-known/security.txt",
    summary = "Contact and policy (base hostname only)",
    responses(
        (status = 200, description = "security.txt", body = String, content_type = "text/plain"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_security_txt() {}

#[utoipa::path(
    get,
    path = "/robots.txt",
    summary = "Allow all crawlers (base hostname only)",
    responses(
        (status = 200, description = "robots.txt", body = String, content_type = "text/plain"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_robots() {}

#[utoipa::path(
    get,
    path = "/assets/redoc.standalone.js",
    summary = "Embedded Redoc bundle for /docs (base hostname only)",
    responses(
        (status = 200, description = "JavaScript", body = String, content_type = "application/javascript"),
        (status = 404, description = "Not found on other hostnames", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_redoc_js() {}

#[utoipa::path(
    get,
    path = "/assets/redoc-init.js",
    summary = "Embedded Redoc initialiser for /docs (base hostname only)",
    responses(
        (status = 200, description = "JavaScript", body = String, content_type = "application/javascript"),
        (status = 404, description = "Not found on other hostnames", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_redoc_init_js() {}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "PQ LAB v1",
        version = env!("PQ_LAB_VERSION"),
        description = "Public endpoints for testing post-quantum TLS handshakes. TLS 1.3 only. Unknown or missing SNI receives handshake_failure. A tool such as Postman or a browser sees its own handshake in the JSON, not your application's.\n\nChecks K1, K2, K3, K4, A1, A2, A3 and A6 follow index/profile/checks.yaml; each endpoint reports only the checks it can decide. On ML-DSA and mixed hosts, receiving the JSON is the A2 or A3 pass. A6 on each ML-DSA host reports pass for the parameter set that host serves.\n\n## Hostnames\n\n{HOSTNAME_TABLE}"
    ),
    paths(
        op_root, op_hello_json, op_healthz, op_readyz, op_version, op_docs,
        op_openapi, op_postman, op_status, op_roots, op_privacy, op_changelog,
        op_security_txt, op_robots, op_redoc_js, op_redoc_init_js
    ),
    components(schemas(
        HandshakeJson, Negotiated, ClientHelloJson, ChainJson, CheckStatus,
        VersionJson, ReadyJson, ReadyCheck, StatusJson, EndpointState,
        ProbeResultJson, CertificateStatus, RootsJson, RootEntry, ErrorJson
    ))
)]
struct ApiDoc;

fn parse_example(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or_else(|_| json!({}))
}

fn set_example(media: &mut Value, example: Value) {
    if let Some(obj) = media.as_object_mut() {
        obj.insert("example".to_string(), example);
    }
}

pub fn build_openapi() -> Value {
    let mut doc = serde_json::to_value(ApiDoc::openapi()).unwrap_or_else(|_| json!({}));
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("openapi".to_string(), json!("3.1.0"));
        let hostnames: Vec<String> = shared::shared()
            .hostnames
            .iter()
            .map(|h| h.hostname.clone())
            .collect();
        obj.insert(
            "servers".to_string(),
            json!([{
                "url": "https://{hostname}",
                "variables": {
                    "hostname": {
                        "default": hostnames.first().cloned().unwrap_or_default(),
                        "enum": hostnames
                    }
                }
            }]),
        );
        if let Some(info) = obj.get_mut("info").and_then(|v| v.as_object_mut()) {
            let desc = info
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace("{HOSTNAME_TABLE}", &hostname_markdown_table());
            info.insert("description".to_string(), json!(desc));
        }
    }

    let ex_base = parse_example(EX_HANDSHAKE_BASE);
    let ex_hello = parse_example(EX_HANDSHAKE_HELLO);
    let ex_pq = parse_example(EX_HANDSHAKE_PQ_ONLY);
    let ex_classical = parse_example(EX_HANDSHAKE_CLASSICAL);
    let ex_44 = parse_example(EX_HANDSHAKE_MLDSA44);
    let ex_65 = parse_example(EX_HANDSHAKE_MLDSA65);
    let ex_87 = parse_example(EX_HANDSHAKE_MLDSA87);
    let ex_mixed = parse_example(EX_HANDSHAKE_MIXED);
    let ex_ready = parse_example(EX_READYZ);
    let ex_ready503 = parse_example(EX_READYZ_503);
    let ex_version = parse_example(EX_VERSION);
    let ex_status = parse_example(EX_STATUS);
    let ex_roots = parse_example(EX_ROOTS);
    let ex_error = parse_example(EX_ERROR);

    if let Some(paths) = doc.get_mut("paths").and_then(|v| v.as_object_mut()) {
        // Examples on every documented response.
        let mut set_media_example =
            |path: &str, method: &str, status: &str, media_type: &str, example: Value| {
                if let Some(media) = paths
                    .get_mut(path)
                    .and_then(|p| p.get_mut(method))
                    .and_then(|m| m.get_mut("responses"))
                    .and_then(|r| r.get_mut(status))
                    .and_then(|s| s.get_mut("content"))
                    .and_then(|c| c.get_mut(media_type))
                {
                    set_example(media, example);
                }
            };
        set_media_example("/", "get", "200", "application/json", ex_hello.clone());
        set_media_example(
            "/hello.json",
            "get",
            "200",
            "application/json",
            ex_hello.clone(),
        );
        set_media_example(
            "/healthz",
            "get",
            "200",
            "text/plain",
            json!(EX_HEALTHZ.trim()),
        );
        set_media_example(
            "/readyz",
            "get",
            "200",
            "application/json",
            ex_ready.clone(),
        );
        set_media_example(
            "/readyz",
            "get",
            "503",
            "application/json",
            ex_ready503.clone(),
        );
        set_media_example(
            "/version",
            "get",
            "200",
            "application/json",
            ex_version.clone(),
        );
        set_media_example(
            "/status",
            "get",
            "200",
            "application/json",
            ex_status.clone(),
        );
        set_media_example(
            "/roots/",
            "get",
            "200",
            "application/json",
            ex_roots.clone(),
        );
        for (path, method) in [
            ("/", "get"),
            ("/hello.json", "get"),
            ("/healthz", "get"),
            ("/readyz", "get"),
            ("/version", "get"),
            ("/docs", "get"),
            ("/openapi.json", "get"),
            ("/postman.json", "get"),
            ("/status", "get"),
            ("/roots/", "get"),
            ("/privacy.txt", "get"),
            ("/changelog", "get"),
            ("/.well-known/security.txt", "get"),
            ("/robots.txt", "get"),
            ("/assets/redoc.standalone.js", "get"),
            ("/assets/redoc-init.js", "get"),
        ] {
            for status in ["405", "429", "404"] {
                set_media_example(path, method, status, "application/json", ex_error.clone());
            }
        }
        // Document the HTML body on the base GET / without dropping JSON.
        if let Some(content) = paths
            .get_mut("/")
            .and_then(|p| p.get_mut("get"))
            .and_then(|m| m.get_mut("responses"))
            .and_then(|r| r.get_mut("200"))
            .and_then(|s| s.get_mut("content"))
            .and_then(|c| c.as_object_mut())
        {
            content.insert(
                "text/html".to_string(),
                json!({"schema": {"type": "string"}, "description": "Landing page on lab.postquantumindex.org"}),
            );
        }
        // Per-hostname captured examples on /hello.json, used by the Postman
        // generator so each hostname request carries its own example.
        let mut host_examples = serde_json::Map::new();
        for (id, example) in [
            ("base", ex_base.clone()),
            ("hello", ex_hello.clone()),
            ("pq-only", ex_pq.clone()),
            ("classical", ex_classical.clone()),
            ("mldsa44", ex_44.clone()),
            ("mldsa65", ex_65.clone()),
            ("mldsa87", ex_87.clone()),
            ("mixed", ex_mixed.clone()),
        ] {
            host_examples.insert(id.to_string(), example);
        }
        if let Some(op) = paths.get_mut("/hello.json").and_then(|p| p.get_mut("get")) {
            if let Some(obj) = op.as_object_mut() {
                obj.insert(
                    "description".to_string(),
                    json!("Examples captured from real local handshakes are stored under lab/examples/handshake/. x-hostname-examples maps each endpoint id to its captured response."),
                );
                obj.insert(
                    "x-hostname-examples".to_string(),
                    Value::Object(host_examples),
                );
            }
        }
    }

    if let Some(schemas) = doc
        .get_mut("components")
        .and_then(|c| c.get_mut("schemas"))
        .and_then(|s| s.as_object_mut())
    {
        for (name, example) in [
            ("HandshakeJson", ex_hello),
            ("VersionJson", ex_version),
            ("ReadyJson", ex_ready),
            ("StatusJson", ex_status),
            ("RootsJson", ex_roots),
            ("ErrorJson", ex_error),
        ] {
            if let Some(schema) = schemas.get_mut(name).and_then(|s| s.as_object_mut()) {
                schema.insert("example".to_string(), example);
            }
        }
    }
    doc
}

pub fn openapi_json() -> &'static str {
    static JSON: OnceLock<String> = OnceLock::new();
    JSON.get_or_init(|| {
        serde_json::to_string_pretty(&build_openapi()).unwrap_or_else(|_| "{}".into())
    })
}
