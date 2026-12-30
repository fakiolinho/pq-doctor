//! `pq-doctor index`: look up a measured verdict in the Post-Quantum Index.

use anyhow::{bail, Context, Result};
use serde_json::Value;

pub fn query_data(text: &str, product: &str, version: Option<&str>) -> Result<Value> {
    let data: Value = serde_json::from_str(text).context("parsing the index JSON")?;
    let products = data
        .get("products")
        .and_then(Value::as_array)
        .context("index JSON has no products array")?;
    let wanted = product.trim().to_ascii_lowercase();
    let found = products.iter().find(|p| {
        p.get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.eq_ignore_ascii_case(&wanted))
            || p.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(&wanted))
    });
    let Some(product_json) = found else {
        bail!("product {product:?} is not in the Post-Quantum Index");
    };
    let versions = product_json
        .get("versions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let selected = match version {
        None => versions.first().cloned(),
        Some(token) => {
            let clean = token.trim().trim_start_matches('v');
            versions
                .iter()
                .find(|v| {
                    v.get("version").and_then(Value::as_str).is_some_and(|x| {
                        x == clean
                            || clean.starts_with(&format!("{x}."))
                            || clean.starts_with(&format!("{x}-"))
                    })
                })
                .cloned()
        }
    };
    let Some(selected) = selected else {
        let available: Vec<String> = versions
            .iter()
            .filter_map(|v| v.get("version").and_then(Value::as_str).map(str::to_string))
            .collect();
        bail!(
            "version {:?} of {product:?} is not measured; available: {}",
            version.unwrap_or("latest"),
            available.join(", ")
        );
    };
    let selected_line = selected
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let cases: Vec<Value> = product_json
        .get("cases")
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .filter(|c| {
                    c.get("version").and_then(Value::as_str) == Some(selected_line.as_str())
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Ok(serde_json::json!({
        "schema": data.get("schema").cloned().unwrap_or(Value::Null),
        "schema_version": data.get("schema_version").cloned().unwrap_or(Value::Null),
        "generated_at": data.get("generated_at").cloned().unwrap_or(Value::Null),
        "product": {
            "id": product_json.get("id").cloned().unwrap_or(Value::Null),
            "name": product_json.get("name").cloned().unwrap_or(Value::Null),
            "category": product_json.get("category").cloned().unwrap_or(Value::Null),
            "url": product_json.get("url").cloned().unwrap_or(Value::Null),
        },
        "version": selected,
        "cases": cases,
    }))
}

pub fn summary(out: &Value) -> String {
    let product = &out["product"];
    let version = &out["version"];
    let name = product["name"].as_str().unwrap_or("?");
    let id = product["id"].as_str().unwrap_or("?");
    let ver = version["version"].as_str().unwrap_or("?");
    let headline = version["headline"].as_str().unwrap_or("Untested");
    let state = version["state"].as_str().unwrap_or("unknown");
    let kex = version["key_exchange"].as_str().unwrap_or("");
    let mut lines = vec![
        format!("{name} {id}/{ver}"),
        format!("  verdict: {headline} ({state})"),
    ];
    if !kex.is_empty() {
        lines.push(format!("  key exchange: {kex}"));
    }
    if let Some(url) = version["url"].as_str() {
        lines.push(format!("  evidence: {url}"));
    }
    if let Some(cases) = out.get("cases").and_then(Value::as_array) {
        for case in cases {
            let role = case["role"].as_str().unwrap_or("case");
            let config = case["config"].as_str().unwrap_or("default");
            let verdict = case["verdict"].as_str().unwrap_or("unknown");
            lines.push(format!("  case {role}/{config}: {verdict}"));
            if let Some(url) = case["url"].as_str() {
                lines.push(format!("    evidence: {url}"));
            }
            if let Some(receipt) = case["receipt_url"].as_str() {
                lines.push(format!("    signed receipt: {receipt}"));
            }
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"{
      "schema": "postquantumindex.verdicts",
      "schema_version": "1.0",
      "products": [
        {"id": "nginx", "name": "nginx", "url": "https://postquantumindex.org/nginx/",
         "versions": [
           {"version": "1.31", "state": "ready", "headline": "PQ ready by default",
            "key_exchange": "X25519MLKEM768", "url": "https://postquantumindex.org/nginx/1.31/"},
           {"version": "1.27", "state": "not_ready", "headline": "Not PQ ready",
            "key_exchange": "X25519", "url": "https://postquantumindex.org/nginx/1.27/"}
         ]}
      ]
    }"#;

    #[test]
    fn finds_latest_and_matching_line() {
        let latest = query_data(DATA, "nginx", None).unwrap();
        assert_eq!(latest["version"]["version"], "1.31");
        let old = query_data(DATA, "NGINX", Some("1.27.5")).unwrap();
        assert_eq!(old["version"]["version"], "1.27");
        assert!(query_data(DATA, "nginx", Some("9.9")).is_err());
        assert!(query_data(DATA, "missing", None).is_err());
    }
}
