#!/usr/bin/env python3
"""Generate src/version_table.rs from index/results/latest.json and index/version_thresholds.yaml.

The header of the generated file marks each rule's evidence as measured or
documented. Run before a release. Exits non-zero on a conflicting verdict for
the same line of a version-decided product.
"""
import json, sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
NAME = {"java": "JDK", "go": "Go", "node": "Node", "openssl": "OpenSSL", "python": "Python", "ruby": "Ruby", "php": "PHP"}

def esc(s): return str(s).replace('\\', '\\\\').replace('"', '\\"')

def build_table(results, config):
    products = config["products"]
    for threshold in config["thresholds"]:
        if not str(threshold.get("source") or "").strip():
            raise SystemExit(
                f"threshold {threshold.get('product')} {threshold.get('line')} has no source link"
            )
    thresholds = {(t["product"], str(t["line"])): t for t in config["thresholds"]}
    rows = []
    for r in results:
        key = str(r.get("key", ""))
        product = key.split("/", 1)[0]
        if product not in products or r.get("role") != "client" or r.get("config") != "default":
            continue
        rows.append((product, str(r.get("version") or ""), r, key))
    rules, base = [], []
    lines = {}
    for product, line, r, key in rows:
        lines.setdefault((product, line), []).append((r, key))
    for (product, line), items in sorted(lines.items()):
        decided = products[product]
        verdicts = {r.get("verdict") == "ready" for r, _ in items}
        if decided == "base_image":
            for r, key in items:
                variant = key.split("/")[-1]
                base.append({
                    "product": product, "line": line, "platform": variant,
                    "version_exact": str(r.get("version_exact") or line),
                    "openssl": str(r.get("tls_library_version") or ""),
                    "default_on": r.get("verdict") == "ready", "source_case_key": key,
                })
            continue
        if len(verdicts) > 1:
            raise SystemExit(f"conflict: {product} {line} has disagreeing verdicts: " + ", ".join(k for _, k in items))
        ready = next(iter(verdicts))
        th = thresholds.get((product, line))
        first = str(th["first_ready"]) if th else None
        if ready and not first:
            raise SystemExit(f"missing threshold for ready line: {product} {line}")
        rules.append({
            "product": product, "line": line, "decided_by": decided,
            "first_ready_patch": first,
            "default_on": ready,
            "evidence": th.get("evidence") if th else "measured",
            "source": th.get("source") if th else f"index/results/latest.json ({items[0][1]})",
            "checked": str(th.get("checked")) if th else "2026-12-30",
            "source_case_key": items[0][1],
        })
    return rules, base

def advice(prefix, rules, product):
    ready = [r for r in rules if r["product"] == product and r["default_on"] and r["first_ready_patch"]]
    ready.sort(key=lambda r: [int(x) for x in r["line"].split(".")])
    vals = []
    for r in ready:
        v = r["first_ready_patch"]
        if product == "node" and r["line"] in {"24", "25", "26"}:
            v = r["line"]
        if v not in vals:
            vals.append(v)
    keep = 2 if product in {"java", "node"} else 1
    vals = vals[:keep]
    return prefix + " " + " or ".join(v + "+" for v in vals) if vals else prefix

def ready_lines(rules, product):
    ready = [r for r in rules if r["product"] == product and r["default_on"] and r["first_ready_patch"]]
    return sorted(ready, key=lambda r: [int(x) for x in str(r["line"]).split(".")])


def advice_values(rules, product):
    vals = []
    for r in ready_lines(rules, product):
        v = str(r["first_ready_patch"])
        if product == "node" and str(r["line"]) in {"24", "25", "26"}:
            v = str(r["line"])
        if v not in vals:
            vals.append(v)
    keep = 2 if product in {"java", "node"} else 1
    return vals[:keep]


def three_part(version):
    parts = str(version).split(".")
    while len(parts) < 3:
        parts.append("0")
    return ".".join(parts)


def generated_constants(rules):
    node_ready = ready_lines(rules, "node")
    node_vals = advice_values(rules, "node")
    go_ready = ready_lines(rules, "go")
    go_vals = advice_values(rules, "go")
    node_low = node_vals[0] if node_vals else "22.20"
    node_high = node_vals[1] if len(node_vals) > 1 else "24"
    node_min_line = str(node_ready[0]["line"]) if node_ready else "22"
    node_low_minor = int(str(node_low).split(".")[1]) if "." in str(node_low) else 0
    node_blocked = f"{node_min_line}.0 to {node_min_line}.{max(node_low_minor - 1, 0)}"
    go_min_line = str(go_ready[0]["line"]) if go_ready else "1.24"
    return {
        "NODE_MIN_LINE": node_min_line,
        "NODE_MIN_LINE_NUM": int(node_min_line),
        "NODE_RECOMMENDED_LINE": node_high,
        "NODE_RECOMMENDED_LINE_NUM": int(node_high),
        "NODE_HIGH_ENGINE": f">={three_part(node_high)}",
        "NODE_LOW_ENGINE": f">={three_part(node_low)}",
        "NODE_RECOMMENDED_PIN": f">={node_high}",
        "NODE_NVMRC_PIN": f"{node_high} (or {node_low})",
        "NODE_BLOCKED_RANGE": node_blocked,
        "GO_MIN_LINE": go_min_line,
    }


def generate(results, config):
    rules, base = build_table(results, config)
    constants = generated_constants(rules)
    out = ["// @generated by scripts/generate_version_table.py from index/results/latest.json",
           "// and index/version_thresholds.yaml. Do not edit by hand; regenerate before a release.",
           "// Each rule names whether first_ready_patch is measured or documented.",
           "",
           "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
           "pub struct VersionRule {",
           "    pub product: &'static str,", "    pub version_line: &'static str,",
           "    pub decided_by: &'static str,",
           "    pub first_ready_patch: Option<&'static str>,",
           "    pub default_on: bool,", "    pub evidence: &'static str,",
           "    pub source: &'static str,", "    pub checked: &'static str,",
           "    pub source_case_key: &'static str,", "}", "",
           "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
           "pub struct BaseImageMeasurement {",
           "    pub product: &'static str,", "    pub version_line: &'static str,",
           "    pub platform: &'static str,", "    pub version_exact: &'static str,",
           "    pub openssl: &'static str,", "    pub default_on: bool,",
           "    pub source_case_key: &'static str,", "}", "",
           "pub const RULES: &[VersionRule] = &["]
    for r in rules:
        first = f'Some("{esc(r["first_ready_patch"])}")' if r["first_ready_patch"] else "None"
        out.append(f'    VersionRule {{ product: "{r["product"]}", version_line: "{r["line"]}", decided_by: "{r["decided_by"]}", first_ready_patch: {first}, default_on: {"true" if r["default_on"] else "false"}, evidence: "{r["evidence"]}", source: "{esc(r["source"])}", checked: "{r["checked"]}", source_case_key: "{esc(r["source_case_key"])}" }},')
    out.append("];")
    out.append("#[allow(dead_code)]")
    out.append("pub const BASE_IMAGE_MEASUREMENTS: &[BaseImageMeasurement] = &[")
    for b in base:
        out.append(f'    BaseImageMeasurement {{ product: "{b["product"]}", version_line: "{b["line"]}", platform: "{esc(b["platform"])}", version_exact: "{esc(b["version_exact"])}", openssl: "{esc(b["openssl"])}", default_on: {"true" if b["default_on"] else "false"}, source_case_key: "{esc(b["source_case_key"])}" }},')
    out.append("];")
    out.append("")
    out.append(f'pub const JAVA_ADVICE: &str = "{esc(advice("JDK", rules, "java"))}";')
    out.append(f'pub const GO_ADVICE: &str = "{esc(advice("Go", rules, "go"))}";')
    out.append(f'pub const NODE_ADVICE: &str = "{esc(advice("Node", rules, "node"))}";')
    out.append(f'pub const OPENSSL_ADVICE: &str = "{esc(advice("OpenSSL", rules, "openssl"))}";')
    for key, value in constants.items():
        if isinstance(value, int):
            out.append(f'pub const {key}: u32 = {value};')
        else:
            out.append(f'pub const {key}: &str = "{esc(value)}";')
    out.append("")
    out.append('''#[allow(dead_code)]
pub fn for_case(key: &str) -> Option<&'static VersionRule> {
    RULES.iter().find(|r| r.source_case_key == key)
}

/// Non-base-image products have one rule per line; base_image products return None.
pub fn for_line(product: &str, version_line: &str) -> Option<&'static VersionRule> {
    RULES.iter().find(|r| r.product == product && r.version_line == version_line)
}

pub fn parse_parts_for_java(v: &str) -> Vec<u64> {
    parse_parts(v)
}

fn parse_parts(v: &str) -> Vec<u64> {
    v.trim_start_matches(|c: char| !c.is_ascii_digit())
        .split(['.', '-', '+', '_'])
        .map_while(|p| p.parse::<u64>().ok())
        .collect()
}

/// Numeric threshold comparison for one rule, e.g. java 25.0.5.1 >= 25.0.5.
pub fn evaluate(product: &str, version_line: &str, exact: &str) -> Option<bool> {
    let rule = for_line(product, version_line)?;
    if !rule.default_on { return Some(false); }
    let first = rule.first_ready_patch?;
    let mut a = parse_parts(exact);
    let mut b = parse_parts(first);
    if a.is_empty() || b.is_empty() { return Some(false); }
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    Some(a >= b)
}

/// Derive the version line from an exact version (major for java/node,
/// major.minor for go/openssl) and evaluate it.
pub fn evaluate_version(product: &str, exact: &str) -> Option<bool> {
    let p = parse_parts(exact);
    let line = match product {
        "java" | "node" => p.first()?.to_string(),
        "go" | "openssl" => format!("{}.{}", p.first()?, p.get(1)?),
        _ => return None,
    };
    evaluate(product, &line, exact)
}

/// Base-image products follow the image's OpenSSL; this states the measured
/// examples instead of claiming a per-version answer.
#[allow(dead_code)]
pub fn base_image_note(product: &str, version_line: &str) -> Option<String> {
    let items: Vec<_> = BASE_IMAGE_MEASUREMENTS.iter().filter(|b| b.product == product && b.version_line == version_line).collect();
    if items.is_empty() { return None; }
    let name = match product { "php" => "PHP", "python" => "Python", "ruby" => "Ruby", _ => product };
    let mut s = format!("{name} {version_line} follows the image's OpenSSL: ready on OpenSSL 3.5+");
    for b in items {
        s.push_str(&format!(", measured {} on {} {} (OpenSSL {})", if b.default_on { "ready" } else { "not ready" }, b.platform, b.version_exact, b.openssl));
    }
    s.push('.');
    Some(s)
}
''')
    return "\n".join(out) + "\n"

def main():
    data = json.loads((ROOT / "index/results/latest.json").read_text())
    config = yaml.safe_load((ROOT / "index/version_thresholds.yaml").read_text())
    text = generate(data.get("results", []), config)
    (ROOT / "src/version_table.rs").write_text(text)
    print("wrote src/version_table.rs")

if __name__ == "__main__":
    main()
