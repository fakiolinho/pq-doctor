//! OpenAPI 3.1 document generated from the Rust response types (utoipa),
//! with examples taken from real captured handshakes under lab/examples/.

use std::sync::OnceLock;

use serde_json::{json, Value};
use utoipa::OpenApi;

use crate::api::*;
use crate::shared;
use crate::state::{PROFILE_RUN_CONNECTIONS, RATE_LIMIT, RATE_WINDOW_SECS};

const EX_HANDSHAKE_BASE: &str = include_str!("../examples/handshake/base.json");
const EX_HANDSHAKE_HELLO: &str = include_str!("../examples/handshake/hello.json");
const EX_HANDSHAKE_PQ_ONLY: &str = include_str!("../examples/handshake/pq-only.json");
const EX_HANDSHAKE_P384_ONLY: &str = include_str!("../examples/handshake/p384-only.json");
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
const EX_ERROR_404: &str = include_str!("../examples/responses/error-404.json");
const EX_ERROR_405: &str = include_str!("../examples/responses/error-405.json");
const EX_ERROR_429: &str = include_str!("../examples/responses/error-429.json");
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
    description = "On every non-base hostname this is the handshake JSON. On lab.postquantumindex.org it is the landing HTML page. The JSON always describes the caller's own handshake, not your application's.",
    responses(
        (status = 200, description = "Handshake JSON, or HTML on the base hostname", body = HandshakeJson, content_type = "application/json"),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded; Retry-After gives seconds until the window resets", body = ErrorJson)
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
    summary = "Liveness (never consumes rate-limit budget)",
    responses(
        (status = 200, description = "ok, no checks", body = String, content_type = "text/plain"),
        (status = 405, description = "Method not allowed", body = ErrorJson)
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
    summary = "Service version, tag, commit, build time, TLS library and OS",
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_status() {}

#[utoipa::path(
    get,
    path = "/roots/",
    summary = "Test CA roots, PEM, fingerprints and key types (base hostname only)",
    responses(
        (status = 200, description = "Test CA roots, fingerprints and key types as JSON", body = RootsJson),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_roots() {}

#[utoipa::path(
    get,
    path = "/roots/{file}",
    summary = "One test CA root certificate in PEM form (base hostname only)",
    params(("file" = String, Path, description = "Root PEM filename, e.g. mldsa65.pem")),
    responses(
        (status = 200, description = "Root PEM", body = String, content_type = "application/x-pem-file"),
        (status = 404, description = "Unknown root, or any other hostname", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_root_file() {}

#[utoipa::path(
    get,
    path = "/llms.txt",
    summary = "Plain-text guide for LLM agents: hosts, checks, JSON fields, limits, caller-handshake rule (base hostname only)",
    responses(
        (status = 200, description = "llms.txt", body = String, content_type = "text/plain"),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_llms() {}

#[utoipa::path(
    get,
    path = "/privacy.txt",
    summary = "What is and is not stored (base hostname only)",
    responses(
        (status = 200, description = "Privacy statement", body = String, content_type = "text/plain"),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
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
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_redoc_init_js() {}

#[utoipa::path(
    get,
    path = "/assets/landing.css",
    summary = "Embedded landing page stylesheet (base hostname only)",
    responses(
        (status = 200, description = "CSS", body = String, content_type = "text/css"),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_landing_css() {}

#[utoipa::path(
    get,
    path = "/assets/landing.js",
    summary = "Embedded landing page script that renders the caller's own handshake (base hostname only)",
    responses(
        (status = 200, description = "JavaScript", body = String, content_type = "application/javascript"),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_landing_js() {}

#[utoipa::path(
    get,
    path = "/assets/mark.svg",
    summary = "Embedded Post-Quantum Index mark used by the landing page and docs (base hostname only)",
    responses(
        (status = 200, description = "SVG image", body = String, content_type = "image/svg+xml"),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_mark_svg() {}

#[utoipa::path(
    get,
    path = "/assets/hammer-control.svg",
    summary = "Embedded sponsor mark used by the landing page and docs (base hostname only)",
    responses(
        (status = 200, description = "SVG image", body = String, content_type = "image/svg+xml"),
        (status = 404, description = "Base hostname only: the other eight hostnames return 404", body = ErrorJson),
        (status = 405, description = "Method not allowed", body = ErrorJson),
        (status = 429, description = "Rate limit exceeded", body = ErrorJson)
    )
)]
#[allow(dead_code)]
fn op_hammer_control_svg() {}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "PQ LAB v1",
        version = env!("PQ_LAB_VERSION"),
        description = "Public endpoints for testing post-quantum TLS handshakes. TLS 1.3 only; HTTP/1.1 only (HTTP/2 is not served); port 80 is closed by design. Unknown or missing SNI receives handshake_failure. A tool such as Postman or a browser sees its own handshake in the JSON, not your application's.\n\nRate limit: {RATE_LIMIT} connections per {RATE_WINDOW_SECS} s per IPv4 address or IPv6 /64 prefix; one measured full pq-doctor profile run is {PROFILE_RUN_CONNECTIONS} connections, so this allows at least three runs per minute. /healthz and loopback are exempt. Exceeded requests get 429 with code rate_limited and Retry-After seconds until the 60 s window resets.\n\nChecks K1, K2, K3, K4, C4, C6, A1, A2, A3 and A6 follow index/profile/checks.yaml; each endpoint reports only the checks it can decide. On ML-DSA and mixed hosts, receiving the JSON is the A2 or A3 pass. A6 on each ML-DSA host reports pass for the parameter set that host serves; K3 is not_triggered with a reason when the client did not send a hybrid in supported_groups with only a classical key share. C4 is reported only on `classical`, with the client's supported_groups order and the group chosen in `check_notes.C4`. C6 is reported only on `p384-only`: completing the handshake is pass, and a client that receives handshake_failure fails C6. The `classical` object reports NIST classical-tier status for the negotiated group, server signature, client fallback and offered signature schemes (unknown code points report `unknown_identifier`); on p384-only it also carries `fallback_exercised` (false for a hybrid or ML-KEM group, true for secp384r1). Server: accepts a ClientHello that offers only post-quantum groups. Client: completes against a server that accepts only post-quantum groups. `pq_only_offer` records whether the client's own ClientHello offered only post-quantum groups.\n\n## Hostnames\n\n{HOSTNAME_TABLE}"
    ),
    paths(
        op_root, op_hello_json, op_healthz, op_readyz, op_version, op_docs,
        op_openapi, op_postman, op_status, op_roots, op_root_file, op_llms,
        op_privacy, op_changelog, op_security_txt, op_robots, op_redoc_js,
        op_redoc_init_js, op_landing_css, op_landing_js, op_mark_svg,
        op_hammer_control_svg
    ),
    components(schemas(
        HandshakeJson, Negotiated, ClientHelloJson, ChainJson, CheckStatus,
        ClassicalJson, ClassicalGroupTier, ClassicalSignatureTier, ClientSignatureOffer,
        NistCatalogRef, VersionJson, ReadyJson, ReadyCheck, StatusJson, EndpointState,
        ProbeResultJson, CertificateStatus, RootsJson, RootEntry, CaKeyType, ErrorJson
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

fn replace_description(desc: &str) -> String {
    desc.replace("{RATE_LIMIT}", &RATE_LIMIT.to_string())
        .replace("{RATE_WINDOW_SECS}", &RATE_WINDOW_SECS.to_string())
        .replace(
            "{PROFILE_RUN_CONNECTIONS}",
            &PROFILE_RUN_CONNECTIONS.to_string(),
        )
        .replace("{HOSTNAME_TABLE}", &hostname_markdown_table())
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
            let desc = replace_description(
                info.get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
            info.insert("description".to_string(), json!(desc));
            info.insert(
                "contact".to_string(),
                json!({
                    "name": "PQ LAB security",
                    "url": "https://github.com/fakiolinho/pq-doctor/security/advisories/new"
                }),
            );
        }
    }

    let ex_base = parse_example(EX_HANDSHAKE_BASE);
    let ex_hello = parse_example(EX_HANDSHAKE_HELLO);
    let ex_pq = parse_example(EX_HANDSHAKE_PQ_ONLY);
    let ex_p384 = parse_example(EX_HANDSHAKE_P384_ONLY);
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
    let ex_404 = parse_example(EX_ERROR_404);
    let ex_405 = parse_example(EX_ERROR_405);
    let ex_429 = parse_example(EX_ERROR_429);

    if let Some(paths) = doc.get_mut("paths").and_then(|v| v.as_object_mut()) {
        let all_paths: Vec<String> = paths.keys().cloned().collect();
        {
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

            for path in all_paths {
                set_media_example(&path, "get", "404", "application/json", ex_404.clone());
                set_media_example(&path, "get", "405", "application/json", ex_405.clone());
                set_media_example(&path, "get", "429", "application/json", ex_429.clone());
            }
        }

        // Give /openapi.json and /postman.json real schemas and descriptions.
        for (path, schema_desc, props, required) in [
            (
                "/openapi.json",
                "OpenAPI 3.1 document generated from the Rust handler and response types",
                json!({
                    "openapi": {"type": "string", "const": "3.1.0"},
                    "info": {"type": "object"},
                    "paths": {"type": "object"},
                    "components": {"type": "object"},
                    "servers": {"type": "array"}
                }),
                json!(["openapi", "info", "paths"]),
            ),
            (
                "/postman.json",
                "Postman collection v2.1 generated from the OpenAPI document",
                json!({
                    "info": {"type": "object"},
                    "item": {"type": "array"},
                    "variable": {"type": "array"}
                }),
                json!(["info", "item"]),
            ),
        ] {
            if let Some(media) = paths
                .get_mut(path)
                .and_then(|p| p.get_mut("get"))
                .and_then(|m| m.get_mut("responses"))
                .and_then(|r| r.get_mut("200"))
                .and_then(|s| s.get_mut("content"))
                .and_then(|c| c.get_mut("application/json"))
            {
                if let Some(obj) = media.as_object_mut() {
                    obj.insert(
                        "schema".to_string(),
                        json!({
                            "type": "object",
                            "description": schema_desc,
                            "properties": props,
                            "required": required
                        }),
                    );
                }
            }
        }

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
        let mut host_examples = serde_json::Map::new();
        for (id, example) in [
            ("base", ex_base.clone()),
            ("hello", ex_hello.clone()),
            ("pq-only", ex_pq.clone()),
            ("p384-only", ex_p384.clone()),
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
                    json!("Examples captured from real handshakes in the Debian 13 / OpenSSL 3.5 container are stored under lab/examples/handshake/. x-hostname-examples maps each endpoint id to its captured response."),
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
            ("ErrorJson", ex_404),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn public_files() -> Vec<PathBuf> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut out = vec![root.join("openapi.json"), root.join("postman.json")];
        for sub in ["examples/handshake", "examples/responses"] {
            if let Ok(entries) = std::fs::read_dir(root.join(sub)) {
                for e in entries.flatten() {
                    out.push(e.path());
                }
            }
        }
        out
    }

    #[test]
    fn no_developer_paths_or_macos_leaks_in_public_examples_or_spec() {
        let forbidden = [
            "/Users/",
            "/home/",
            "/opt/homebrew",
            "homebrew",
            "macos",
            "/var/lib/",
            "/etc/pq-lab",
        ];
        for path in public_files() {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let low = text.to_lowercase();
            for needle in forbidden {
                assert!(
                    !low.contains(needle),
                    "{} contains forbidden {needle:?}",
                    path.display()
                );
            }
        }
        let generated = openapi_json().to_lowercase();
        for needle in forbidden {
            assert!(
                !generated.contains(needle),
                "generated OpenAPI contains {needle:?}"
            );
        }
    }

    #[test]
    fn status_specific_error_examples_and_contact() {
        let doc = build_openapi();
        let contact = &doc["info"]["contact"]["url"];
        assert_eq!(
            contact,
            "https://github.com/fakiolinho/pq-doctor/security/advisories/new"
        );
        for (path, _) in doc["paths"].as_object().unwrap() {
            let Some(responses) = doc["paths"][path]["get"]["responses"].as_object() else {
                continue;
            };
            for (status, code) in [
                ("404", "not_found"),
                ("405", "method_not_allowed"),
                ("429", "rate_limited"),
            ] {
                if let Some(media) = responses
                    .get(status)
                    .and_then(|r| r.get("content"))
                    .and_then(|c| c.get("application/json"))
                {
                    assert_eq!(
                        media["example"]["code"], code,
                        "{path} {status} example code"
                    );
                }
            }
        }
        for path in ["/openapi.json", "/postman.json"] {
            let schema = &doc["paths"][path]["get"]["responses"]["200"]["content"]
                ["application/json"]["schema"];
            assert_eq!(schema["type"], "object", "{path} schema");
            assert!(schema["description"].as_str().unwrap().len() > 10);
            assert!(schema["properties"].is_object(), "{path} properties");
        }
        for path in [
            "/docs",
            "/openapi.json",
            "/postman.json",
            "/status",
            "/roots/",
            "/llms.txt",
            "/privacy.txt",
            "/changelog",
            "/.well-known/security.txt",
            "/robots.txt",
            "/assets/redoc.standalone.js",
            "/assets/redoc-init.js",
            "/assets/landing.css",
            "/assets/landing.js",
            "/assets/mark.svg",
            "/assets/hammer-control.svg",
        ] {
            assert!(
                doc["paths"][path]["get"]["responses"]["404"].is_object(),
                "{path} missing 404"
            );
        }
    }
}
