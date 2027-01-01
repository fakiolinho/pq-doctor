//! NIST cryptographic status catalog and tier logic.
//!
//! This is the single implementation of the classical-tier rules. It loads the
//! vendored NIST catalog (`data/nist/0.1.0/crypto-status.json`) and the mapping
//! table (`data/nist/mapping.yaml`) at compile time. The CLI exposes a hidden
//! batch entry point (`pq-doctor __nist_tier`) so index scripts use this exact
//! implementation instead of maintaining a second copy.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{json, Map, Value};

const MAPPING_YAML: &str = include_str!("../data/nist/mapping.yaml");
const CATALOG_JSON: &str = include_str!("../data/nist/0.1.0/crypto-status.json");
const CATALOG_SCHEMA_JSON: &str = include_str!("../data/nist/0.1.0/crypto-status.schema.json");
const SOURCE_JSON: &str = include_str!("../data/nist/0.1.0/SOURCE.json");

#[derive(Debug)]
struct Section {
    default_use: Option<String>,
    by_identifier: BTreeMap<String, Value>,
    rules: Vec<Value>,
}

#[derive(Debug)]
struct Catalog {
    version: String,
    schema_version: String,
    sha256: String,
    retrieved_at: Option<String>,
    source: String,
    path: String,
    matches_vendored: bool,
    records: BTreeMap<String, Value>,
    sections: BTreeMap<String, Section>,
    unmapped: BTreeMap<String, Value>,
}

pub const VENDORED_DATASET_VERSION: &str = "0.1.0";
const VENDORED_CATALOG_PATH: &str = "data/nist/0.1.0/crypto-status.json";

fn mismatch_warning() -> String {
    format!(
        "Catalog supplied by the user. It does not match the NIST dataset {VENDORED_DATASET_VERSION} shipped with pq-doctor."
    )
}

fn build_catalog(
    catalog_value: &Value,
    sha256: String,
    retrieved_at: Option<String>,
    source: String,
    path: String,
    matches_vendored: bool,
) -> Catalog {
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(MAPPING_YAML).expect("vendored NIST mapping YAML parses");
    let mapping: Value =
        serde_json::to_value(yaml).expect("vendored NIST mapping converts to JSON values");
    let mut records = BTreeMap::new();
    for record in catalog_value["records"]
        .as_array()
        .expect("catalog records array")
    {
        let id = record["id"].as_str().expect("record id").to_string();
        records.insert(id, record.clone());
    }
    let mut sections = BTreeMap::new();
    for (name, section_value) in mapping.as_object().expect("mapping object") {
        if matches!(
            name.as_str(),
            "format" | "catalog_version" | "catalog_schema_version" | "unmapped"
        ) {
            continue;
        }
        let default_use = section_value
            .get("default_use")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut by_identifier = BTreeMap::new();
        if let Some(entries) = section_value.get("entries").and_then(Value::as_object) {
            for entry in entries.values() {
                if let Some(identifiers) = entry.get("identifiers").and_then(Value::as_array) {
                    for identifier in identifiers {
                        if let Some(identifier) = identifier.as_str() {
                            by_identifier.insert(identifier.to_string(), entry.clone());
                        }
                    }
                }
            }
        }
        let rules = section_value
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        sections.insert(
            name.clone(),
            Section {
                default_use,
                by_identifier,
                rules,
            },
        );
    }
    let mut unmapped = BTreeMap::new();
    for item in mapping["unmapped"].as_array().cloned().unwrap_or_default() {
        if let Some(identifier) = item.get("identifier").and_then(Value::as_str) {
            unmapped.insert(identifier.to_string(), item.clone());
        }
    }
    Catalog {
        version: catalog_value["dataset"]["version"]
            .as_str()
            .unwrap_or("0.1.0")
            .to_string(),
        schema_version: catalog_value["schema_version"]
            .as_str()
            .unwrap_or("0.3.0")
            .to_string(),
        sha256,
        retrieved_at,
        source,
        path,
        matches_vendored,
        records,
        sections,
        unmapped,
    }
}

fn embedded_catalog() -> Arc<Catalog> {
    static CATALOG: OnceLock<Arc<Catalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| {
            let catalog_value: Value =
                serde_json::from_str(CATALOG_JSON).expect("vendored NIST catalog JSON parses");
            let source: Value =
                serde_json::from_str(SOURCE_JSON).expect("vendored NIST SOURCE.json parses");
            let sha256 = source["files"]
                .as_array()
                .and_then(|files| files.iter().find(|f| f["name"] == "crypto-status.json"))
                .and_then(|f| f["sha256"].as_str())
                .unwrap_or("")
                .to_string();
            let retrieved_at = source["retrieved_at"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Arc::new(build_catalog(
                &catalog_value,
                sha256,
                retrieved_at,
                "vendored".into(),
                VENDORED_CATALOG_PATH.into(),
                true,
            ))
        })
        .clone()
}

fn override_slot() -> &'static Mutex<Option<Arc<Catalog>>> {
    static OVERRIDE: OnceLock<Mutex<Option<Arc<Catalog>>>> = OnceLock::new();
    OVERRIDE.get_or_init(|| Mutex::new(None))
}

fn active_catalog() -> Arc<Catalog> {
    if let Ok(guard) = override_slot().lock() {
        if let Some(catalog) = guard.as_ref() {
            return catalog.clone();
        }
    }
    embedded_catalog()
}

fn as_of_slot() -> &'static Mutex<Option<String>> {
    static AS_OF: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    AS_OF.get_or_init(|| Mutex::new(None))
}

fn valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if bytes
        .iter()
        .enumerate()
        .any(|(i, b)| !(i == 4 || i == 7) && !b.is_ascii_digit())
    {
        return false;
    }
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    let year: u32 = value[..4].parse().unwrap_or(0);
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    day <= days
}

/// Configure `--as-of` and `--nist-catalog` for this process.
pub fn configure(as_of: Option<&str>, catalog_path: Option<&Path>) -> Result<()> {
    if let Some(date) = as_of {
        if !valid_date(date) {
            anyhow::bail!("--as-of must be YYYY-MM-DD (got {date:?})");
        }
        if let Ok(mut guard) = as_of_slot().lock() {
            *guard = Some(date.to_string());
        }
    } else if let Ok(mut guard) = as_of_slot().lock() {
        *guard = None;
    }
    if let Some(path) = catalog_path {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading NIST catalog {}", path.display()))?;
        let catalog_value: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing NIST catalog {}", path.display()))?;
        let schema: Value =
            serde_json::from_str(CATALOG_SCHEMA_JSON).expect("vendored NIST schema parses");
        let validator = jsonschema::draft202012::new(&schema)
            .context("compiling vendored NIST catalog schema")?;
        if let Err(error) = validator.validate(&catalog_value) {
            anyhow::bail!(
                "NIST catalog {} does not validate against the schema: {error}",
                path.display()
            );
        }
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        let sha256: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let vendored = embedded_catalog();
        let matches_vendored = sha256 == vendored.sha256;
        let source_path = path.with_file_name("SOURCE.json");
        let retrieved_at = std::fs::read(&source_path)
            .ok()
            .and_then(|data| serde_json::from_slice::<Value>(&data).ok())
            .and_then(|source| {
                source
                    .get("retrieved_at")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        let catalog = Arc::new(build_catalog(
            &catalog_value,
            sha256,
            retrieved_at,
            "user_supplied".into(),
            path.display().to_string(),
            matches_vendored,
        ));
        if !matches_vendored {
            eprintln!("{}", mismatch_warning());
        }
        if let Ok(mut guard) = override_slot().lock() {
            *guard = Some(catalog);
        }
    } else if let Ok(mut guard) = override_slot().lock() {
        *guard = None;
    }
    Ok(())
}

/// The warning shown when `--nist-catalog` is not the vendored NIST dataset.
pub fn catalog_warning() -> Option<String> {
    let catalog = active_catalog();
    (!catalog.matches_vendored).then(mismatch_warning)
}

/// The active catalog dataset version.
pub fn catalog_version() -> String {
    active_catalog().version.clone()
}

/// The top-level `nist_catalog` object for `--profile nist` reports.
pub fn catalog_metadata() -> Value {
    let catalog = active_catalog();
    let mut value = json!({
        "dataset_version": catalog.version,
        "schema_version": catalog.schema_version,
        "sha256": catalog.sha256,
        "retrieved_at": catalog.retrieved_at,
        "source": catalog.source,
        "path": catalog.path,
        "matches_vendored": catalog.matches_vendored,
    });
    if let Some(warning) = catalog_warning() {
        value["warning"] = json!(warning);
    }
    value
}

/// The active `--as-of` date (defaults to today UTC).
pub fn current_as_of() -> String {
    if let Ok(guard) = as_of_slot().lock() {
        if let Some(date) = guard.as_ref() {
            return date.clone();
        }
    }
    today_utc()
}

/// Evaluate a tier using the process-wide `--as-of` date.
pub fn tier_current(
    namespace: &str,
    identifier: &str,
    use_: Option<&str>,
    parameters: &Map<String, Value>,
) -> Value {
    let as_of = current_as_of();
    tier(namespace, identifier, use_, &as_of, parameters)
}

/// One-line table cell: status and the date it changes.
pub fn short_label(tier: &Value) -> String {
    let status = tier
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown_identifier");
    let base = match tier.get("changes_on").and_then(Value::as_str) {
        Some(date) => format!("{status} (changes {date})"),
        None => status.to_string(),
    };
    match tier.get("headline_note").and_then(Value::as_str) {
        Some(note) => format!("{base}; {note}"),
        None => base,
    }
}

fn base_result(catalog: &Catalog, status: &str, record_id: Option<&str>) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("status".into(), Value::String(status.to_string()));
    map.insert("changes_on".into(), Value::Null);
    map.insert("changes_to".into(), Value::Null);
    map.insert(
        "record_id".into(),
        record_id
            .map(|id| Value::String(id.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "catalog_version".into(),
        Value::String(catalog.version.clone()),
    );
    map
}

fn not_determined(
    catalog: &Catalog,
    record_id: Option<&str>,
    missing: Vec<String>,
    candidates: Option<Vec<String>>,
    note: Option<&str>,
) -> Value {
    let mut map = base_result(catalog, "not_determined", record_id);
    if !missing.is_empty() {
        map.insert("missing".into(), json!(missing));
    }
    if let Some(candidates) = candidates {
        map.insert("candidates".into(), json!(candidates));
    }
    if let Some(note) = note {
        map.insert("note".into(), Value::String(note.to_string()));
    }
    Value::Object(map)
}

fn static_not_in_catalog(catalog: &Catalog, note: Option<&str>) -> Value {
    let mut map = base_result(catalog, "not_in_nist_catalog", None);
    if let Some(note) = note {
        map.insert("note".into(), Value::String(note.to_string()));
    }
    Value::Object(map)
}

fn match_rule(rule: &Value, identifier: &str) -> Option<Value> {
    let pattern = rule.get("pattern")?.as_str()?;
    // The vendored mapping currently has one rule pattern. Keep the match
    // explicit so an unsupported pattern cannot silently mis-map an identifier.
    if pattern != "^RSA-([0-9]+)$" {
        return None;
    }
    let digits = identifier.strip_prefix("RSA-")?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let bits: u64 = digits.parse().ok()?;
    let parameter = rule.get("parameter")?.as_str()?.to_string();
    let record_id = rule.get("record_id")?.as_str()?.to_string();
    let mut parameters = Map::new();
    parameters.insert(parameter, json!(bits));
    let mut entry = Map::new();
    entry.insert("identifiers".into(), json!([identifier]));
    entry.insert("record_id".into(), Value::String(record_id));
    entry.insert("parameters".into(), Value::Object(parameters));
    entry.insert("requires".into(), json!([]));
    if let Some(source) = rule.get("source") {
        entry.insert("source".into(), source.clone());
    }
    if let Some(note) = rule.get("note") {
        entry.insert("note".into(), note.clone());
    }
    Some(Value::Object(entry))
}

fn lookup(catalog: &Catalog, namespace: &str, identifier: &str) -> Option<(Option<String>, Value)> {
    let section = catalog.sections.get(namespace)?;
    if let Some(entry) = section.by_identifier.get(identifier) {
        return Some((section.default_use.clone(), entry.clone()));
    }
    for rule in &section.rules {
        if let Some(entry) = match_rule(rule, identifier) {
            return Some((section.default_use.clone(), entry));
        }
    }
    None
}

fn use_matches(requested: &str, uses: &Value) -> bool {
    let uses: Vec<&str> = uses
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if uses.contains(&requested) {
        return true;
    }
    // "key establishment (new)" is spelled ke-initiate on key-agreement rows
    // and key-establish on the ML-KEM KEM row in the NIST catalog.
    matches!(
        (requested, uses.as_slice()),
        ("ke-initiate", u) if u.contains(&"key-establish")
    ) || matches!(
        (requested, uses.as_slice()),
        ("key-establish", u) if u.contains(&"ke-initiate")
    )
}

fn record_matches_use(record: &Value, requested: &str) -> bool {
    record
        .get("status")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().any(|row| use_matches(requested, &row["uses"])))
        .unwrap_or(false)
}

fn value_eq(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => a == b,
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Number(a), Value::String(b)) | (Value::String(b), Value::Number(a)) => {
            a.to_string() == *b
        }
        _ => left == right,
    }
}

fn constraint_matches(constraint: &Value, supplied: &Value) -> bool {
    if let Some(values) = constraint.as_array() {
        return values.iter().any(|value| value_eq(value, supplied));
    }
    if let Some(bounds) = constraint.as_object() {
        let number = supplied
            .as_i64()
            .or_else(|| supplied.as_str().and_then(|s| s.parse::<i64>().ok()));
        let Some(number) = number else {
            return false;
        };
        if let Some(gte) = bounds.get("gte").and_then(Value::as_i64) {
            if number < gte {
                return false;
            }
        }
        if let Some(lt) = bounds.get("lt").and_then(Value::as_i64) {
            if number >= lt {
                return false;
            }
        }
        return true;
    }
    value_eq(constraint, supplied)
}

fn row_parameter_state(row: &Value, supplied: &Map<String, Value>) -> (bool, Vec<String>, bool) {
    let parameters = row
        .get("parameters")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut missing = Vec::new();
    let mut present_ok = true;
    for (key, constraint) in &parameters {
        match supplied.get(key) {
            None => missing.push(key.clone()),
            Some(value) => {
                if !constraint_matches(constraint, value) {
                    present_ok = false;
                }
            }
        }
    }
    let matched = missing.is_empty() && present_ok;
    (matched, missing, present_ok)
}

fn timeline_step<'a>(row: &'a Value, as_of: &str) -> Option<(usize, &'a Value)> {
    let timeline = row.get("timeline")?.as_array()?;
    for (index, step) in timeline.iter().enumerate() {
        let from = step.get("from").and_then(Value::as_str);
        let until = step.get("until").and_then(Value::as_str);
        if from.is_none_or(|from| as_of >= from) && until.is_none_or(|until| as_of <= until) {
            return Some((index, step));
        }
    }
    None
}

fn normalize_status(status: &str) -> &str {
    match status {
        "legacy-use" => "legacy_use",
        other => other,
    }
}

fn status_rank(status: &str) -> i32 {
    match status {
        "acceptable" => 0,
        "deprecated" => 1,
        "legacy_use" => 2,
        "disallowed" => 3,
        _ => 4,
    }
}

fn worst_status<'a>(statuses: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    statuses
        .into_iter()
        .max_by_key(|status| status_rank(status))
}

fn missing_from_requires(entry: &Value, merged: &Map<String, Value>) -> Vec<String> {
    entry
        .get("requires")
        .and_then(Value::as_array)
        .map(|requires| {
            requires
                .iter()
                .filter_map(Value::as_str)
                .filter(|param| !merged.contains_key(*param))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn transition_dates(rows: &[&Value], as_of: &str) -> Vec<String> {
    let mut dates = BTreeSet::new();
    for row in rows {
        if let Some(timeline) = row.get("timeline").and_then(Value::as_array) {
            for step in timeline {
                if let Some(from) = step.get("from").and_then(Value::as_str) {
                    if from > as_of {
                        dates.insert(from.to_string());
                    }
                }
            }
        }
    }
    dates.into_iter().collect()
}

fn timeline_has_dates(row: &Value) -> bool {
    row.get("timeline")
        .and_then(Value::as_array)
        .is_some_and(|timeline| {
            timeline
                .iter()
                .any(|step| step.get("from").is_some() || step.get("until").is_some())
        })
}

fn hash_row_for_use<'a>(
    hash_record: &'a Value,
    use_: &str,
    as_of: &str,
    existing_signature: bool,
) -> Option<&'a Value> {
    let rows = hash_record.get("status").and_then(Value::as_array)?;
    let mut row = rows.iter().find(|row| use_matches(use_, &row["uses"]))?;
    if existing_signature && use_ == "sign" {
        let no_date_disallowed = !timeline_has_dates(row)
            && timeline_step(row, as_of)
                .and_then(|(_, step)| step.get("status"))
                .and_then(Value::as_str)
                == Some("disallowed");
        if no_date_disallowed {
            if let Some(apply_row) = rows.iter().find(|row| use_matches("apply", &row["uses"])) {
                row = apply_row;
            }
        }
    }
    Some(row)
}

fn signing_disallowed_date(
    catalog: &Catalog,
    record_id: &str,
    entry: &Value,
    supplied: &Map<String, Value>,
) -> Option<String> {
    let mut responses: Vec<&Value> = Vec::new();
    if let Some(record) = catalog.records.get(record_id) {
        if let Some(rows) = record.get("status").and_then(Value::as_array) {
            let matched: Vec<&Value> = rows
                .iter()
                .filter(|row| use_matches("sign", &row["uses"]))
                .filter(|row| row_parameter_state(row, supplied).0)
                .collect();
            responses.extend(matched);
        }
    }
    let empty = Map::new();
    if let Some(hash_ids) = entry.get("with").and_then(Value::as_array) {
        for hash_id in hash_ids.iter().filter_map(Value::as_str) {
            if let Some(hash_record) = catalog.records.get(hash_id) {
                if let Some(row) = hash_row_for_use(hash_record, "sign", "9999-12-31", true) {
                    if row_parameter_state(row, &empty).0 {
                        responses.push(row);
                    }
                }
            }
        }
    }
    let mut earliest: Option<String> = None;
    for row in responses {
        if let Some(timeline) = row.get("timeline").and_then(Value::as_array) {
            for step in timeline {
                if step.get("status").and_then(Value::as_str) == Some("disallowed") {
                    if let Some(from) = step.get("from").and_then(Value::as_str) {
                        if earliest.as_deref().is_none_or(|e| from < e) {
                            earliest = Some(from.to_string());
                        }
                    }
                }
            }
        }
    }
    earliest
}

fn evaluate_record(
    catalog: &Catalog,
    record_id: &str,
    use_: &str,
    entry: Option<&Value>,
    supplied: &Map<String, Value>,
    as_of: &str,
    existing_signature: bool,
) -> Value {
    let Some(record) = catalog.records.get(record_id) else {
        return not_determined(
            catalog,
            Some(record_id),
            vec![],
            None,
            Some("record_id is not present in the vendored catalog"),
        );
    };
    let rows = record
        .get("status")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let matching_use: Vec<&Value> = rows
        .iter()
        .filter(|row| use_matches(use_, &row["uses"]))
        .collect();
    if matching_use.is_empty() {
        return not_determined(
            catalog,
            Some(record_id),
            vec![],
            None,
            Some(&format!(
                "catalog record {record_id} has no status row for use {use_}"
            )),
        );
    }

    let mut matched: Vec<&Value> = Vec::new();
    let mut missing = BTreeSet::new();
    for row in &matching_use {
        let (ok, row_missing, present_ok) = row_parameter_state(row, supplied);
        if ok {
            matched.push(*row);
        } else if present_ok && !row_missing.is_empty() {
            for param in row_missing {
                missing.insert(param);
            }
        }
    }
    if matched.is_empty() {
        if !missing.is_empty() {
            return not_determined(
                catalog,
                Some(record_id),
                missing.into_iter().collect(),
                None,
                None,
            );
        }
        return not_determined(
            catalog,
            Some(record_id),
            vec![],
            None,
            Some(&format!(
                "no catalog status row for record {record_id} matches the supplied parameters"
            )),
        );
    }
    // Multiple rows for one use and parameter set should not occur in the
    // vendored catalog. Refuse to guess if a future catalog introduces one.
    if matched.len() > 1 {
        return not_determined(
            catalog,
            Some(record_id),
            vec![],
            None,
            Some(&format!(
                "catalog record {record_id} has multiple matching status rows"
            )),
        );
    }
    let row = matched[0];
    let Some((_active_index, active_step)) = timeline_step(row, as_of) else {
        return not_determined(
            catalog,
            Some(record_id),
            vec![],
            None,
            Some(&format!("no timeline entry is active on {as_of}")),
        );
    };

    let algorithm_status =
        normalize_status(active_step["status"].as_str().unwrap_or("not_determined"));
    let mut statuses = vec![algorithm_status];
    let mut hash_rows: Vec<&Value> = Vec::new();

    if let Some(entry) = entry {
        if let Some(hash_ids) = entry.get("with").and_then(Value::as_array) {
            for hash_id in hash_ids.iter().filter_map(Value::as_str) {
                if let Some(hash_record) = catalog.records.get(hash_id) {
                    if let Some(hash_row) =
                        hash_row_for_use(hash_record, use_, as_of, existing_signature)
                    {
                        if let Some((_, step)) = timeline_step(hash_row, as_of) {
                            if let Some(status) = step.get("status").and_then(Value::as_str) {
                                statuses.push(normalize_status(status));
                                hash_rows.push(hash_row);
                            }
                        }
                    }
                }
            }
        }
    }

    let status = worst_status(statuses).unwrap_or(algorithm_status);
    let mut result = base_result(catalog, status, Some(record_id));

    // Find the next date on which the combined status changes.
    let mut all_rows: Vec<&Value> = Vec::with_capacity(1 + hash_rows.len());
    all_rows.push(row);
    all_rows.extend(hash_rows);
    for date in transition_dates(&all_rows, as_of) {
        let mut future_statuses = Vec::new();
        for each_row in &all_rows {
            if let Some((_, step)) = timeline_step(each_row, &date) {
                if let Some(future_status) = step.get("status").and_then(Value::as_str) {
                    future_statuses.push(normalize_status(future_status));
                }
            }
        }
        if let Some(future) = worst_status(future_statuses) {
            if future != status {
                result.insert("changes_on".into(), Value::String(date));
                result.insert("changes_to".into(), Value::String(future.to_string()));
                break;
            }
        }
    }

    if let Some(entry) = entry {
        if let Some(note) = entry.get("note").and_then(Value::as_str) {
            result.insert("note".into(), Value::String(note.to_string()));
        }
        if let Some(with) = entry.get("with") {
            result.insert("with".into(), with.clone());
        }
        if let Some(classical) = entry.get("classical_component") {
            if let Some(component) = evaluate_classical_component(catalog, classical, use_, as_of) {
                result.insert("classical_component".into(), component);
            }
        }
    }
    Value::Object(result)
}

fn evaluate_classical_component(
    catalog: &Catalog,
    component: &Value,
    use_: &str,
    as_of: &str,
) -> Option<Value> {
    if let Some(tier) = component.get("tier").and_then(Value::as_str) {
        if tier == "not_in_nist_catalog" {
            let note = component.get("note").and_then(Value::as_str);
            return Some(static_not_in_catalog(catalog, note));
        }
    }
    let record_id = component.get("record_id").and_then(Value::as_str)?;
    let parameters = component
        .get("parameters")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    Some(evaluate_record(
        catalog,
        record_id,
        use_,
        None,
        &parameters,
        as_of,
        false,
    ))
}

/// Evaluate one identifier under the NIST catalog mapping.
///
/// The lookup is strictly `(namespace, identifier)`; there is no global
/// identifier lookup. `parameters` supplies values required by the mapping
/// (for example `curve` or `modulus_bits`); fixed mapping parameters take
/// precedence. A missing input returns `not_determined` naming it.
pub fn tier(
    namespace: &str,
    identifier: &str,
    use_: Option<&str>,
    as_of: &str,
    parameters: &Map<String, Value>,
) -> Value {
    tier_impl(namespace, identifier, use_, as_of, parameters, None)
}

/// Evaluate an existing certificate or chain signature made at `not_before`.
///
/// A signature issued while signing with the algorithm was acceptable or
/// deprecated is judged against the catalog's verification timeline (for
/// example `legacy_use` after signing became disallowed). A signature issued on
/// or after signing became disallowed is `disallowed` with an explicit note.
pub fn existing_signature_tier(
    namespace: &str,
    identifier: &str,
    as_of: &str,
    parameters: &Map<String, Value>,
    not_before: &str,
) -> Value {
    tier_impl(
        namespace,
        identifier,
        Some("sign"),
        as_of,
        parameters,
        Some(not_before),
    )
}

fn tier_impl(
    namespace: &str,
    identifier: &str,
    use_: Option<&str>,
    as_of: &str,
    parameters: &Map<String, Value>,
    existing_signature: Option<&str>,
) -> Value {
    let catalog = active_catalog();
    let catalog = catalog.as_ref();

    let Some((default_use, entry)) = lookup(catalog, namespace, identifier) else {
        if let Some(item) = catalog.unmapped.get(identifier) {
            let note = item
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("not in the NIST catalog");
            let mut result = static_not_in_catalog(catalog, Some(note));
            if let Some(source) = item.get("source").and_then(Value::as_str) {
                if let Some(obj) = result.as_object_mut() {
                    obj.insert("source".into(), Value::String(source.to_string()));
                }
            }
            return result;
        }
        eprintln!("pq-doctor: unknown_identifier namespace={namespace} identifier={identifier}");
        let mut map = base_result(catalog, "unknown_identifier", None);
        map.insert("namespace".into(), Value::String(namespace.to_string()));
        map.insert("identifier".into(), Value::String(identifier.to_string()));
        map.insert(
            "note".into(),
            Value::String("identifier is in neither the mapping nor the unmapped list".into()),
        );
        return Value::Object(map);
    };

    if let Some(tier_value) = entry.get("tier").and_then(Value::as_str) {
        if tier_value == "not_in_nist_catalog" {
            let note = entry.get("note").and_then(Value::as_str);
            let mut result = static_not_in_catalog(catalog, note);
            if let Some(classical) = entry.get("classical_component") {
                let component_use = use_
                    .map(str::to_string)
                    .or_else(|| entry.get("use").and_then(Value::as_str).map(str::to_string))
                    .or_else(|| default_use.clone());
                let component_use = component_use.as_deref().unwrap_or("ke-initiate");
                if let Some(component) =
                    evaluate_classical_component(catalog, classical, component_use, as_of)
                {
                    if let Some(obj) = result.as_object_mut() {
                        obj.insert("classical_component".into(), component);
                    }
                }
            }
            return result;
        }
    }

    let mut requested_use = use_.map(str::to_string);
    if requested_use.is_none() {
        if let Some(entry_use) = entry.get("use").and_then(Value::as_str) {
            requested_use = Some(entry_use.to_string());
        }
    }
    if requested_use.is_none() {
        match default_use {
            Some(default) => requested_use = Some(default),
            None => {
                let record_id = entry.get("record_id").and_then(Value::as_str);
                let candidates = entry
                    .get("record_ids")
                    .and_then(Value::as_array)
                    .map(|ids| {
                        ids.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    });
                return not_determined(
                    catalog,
                    record_id,
                    vec!["use".into()],
                    candidates,
                    Some(&format!(
                        "namespace {namespace} has no default_use; pass use explicitly"
                    )),
                );
            }
        }
    }
    let use_ = requested_use.expect("use resolved");

    let record_id = if let Some(record_ids) = entry.get("record_ids").and_then(Value::as_array) {
        let all: Vec<String> = record_ids
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let matching: Vec<String> = all
            .iter()
            .filter(|rid| {
                catalog
                    .records
                    .get(*rid)
                    .map(|record| record_matches_use(record, &use_))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        if matching.len() != 1 {
            let candidates = if matching.is_empty() { all } else { matching };
            return not_determined(
                catalog,
                None,
                vec![],
                Some(candidates),
                Some(&format!(
                    "use {use_} does not select exactly one record for {namespace}/{identifier}"
                )),
            );
        }
        matching[0].clone()
    } else if let Some(record_id) = entry.get("record_id").and_then(Value::as_str) {
        record_id.to_string()
    } else {
        return not_determined(
            catalog,
            None,
            vec![],
            None,
            Some("mapping entry has neither record_id nor record_ids"),
        );
    };

    let mut merged = parameters.clone();
    if let Some(fixed) = entry.get("parameters").and_then(Value::as_object) {
        for (key, value) in fixed {
            merged.insert(key.clone(), value.clone());
        }
    }
    let missing = missing_from_requires(&entry, &merged);
    if !missing.is_empty() {
        return not_determined(
            catalog,
            Some(&record_id),
            missing,
            None,
            Some("required parameter missing; no default is assumed"),
        );
    }
    if let Some(not_before) = existing_signature {
        if !valid_date(not_before) {
            return not_determined(
                catalog,
                Some(&record_id),
                vec![],
                None,
                Some(&format!(
                    "certificate notBefore must be YYYY-MM-DD (got {not_before:?})"
                )),
            );
        }
        let issued = evaluate_record(
            catalog,
            &record_id,
            &use_,
            Some(&entry),
            &merged,
            not_before,
            true,
        );
        let issued_status = issued["status"].as_str().unwrap_or("");
        if issued_status == "disallowed" {
            let dated_disallow = signing_disallowed_date(catalog, &record_id, &entry, &merged);
            if dated_disallow
                .as_deref()
                .is_some_and(|date| not_before >= date)
            {
                let mut map = base_result(catalog, "disallowed", Some(&record_id));
                map.insert(
                    "note".into(),
                    json!("issued after signing with this algorithm was disallowed"),
                );
                if let Some(with) = entry.get("with") {
                    map.insert("with".into(), with.clone());
                }
                return Value::Object(map);
            }
        }
        if matches!(
            issued_status,
            "not_determined" | "unknown_identifier" | "not_in_nist_catalog"
        ) {
            return issued;
        }
        return evaluate_record(
            catalog,
            &record_id,
            "verify",
            Some(&entry),
            &merged,
            as_of,
            false,
        );
    }
    evaluate_record(
        catalog,
        &record_id,
        &use_,
        Some(&entry),
        &merged,
        as_of,
        false,
    )
}

fn today_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

fn batch_query(request: &Value) -> Value {
    let catalog = active_catalog();
    let catalog = catalog.as_ref();
    let default_as_of = request
        .get("as_of")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(today_utc);
    let queries = request
        .get("queries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let results: Vec<Value> = queries
        .iter()
        .map(|query| {
            let namespace = query.get("namespace").and_then(Value::as_str).unwrap_or("");
            let identifier = query
                .get("identifier")
                .and_then(Value::as_str)
                .unwrap_or("");
            let use_ = query.get("use").and_then(Value::as_str);
            let as_of = query
                .get("as_of")
                .and_then(Value::as_str)
                .unwrap_or(&default_as_of);
            let parameters = query
                .get("parameters")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let not_before = query
                .get("not_before")
                .or_else(|| query.get("notBefore"))
                .and_then(Value::as_str);
            if let Some(not_before) = not_before {
                existing_signature_tier(namespace, identifier, as_of, &parameters, not_before)
            } else {
                tier(namespace, identifier, use_, as_of, &parameters)
            }
        })
        .collect();
    json!({
        "catalog_version": catalog.version,
        "schema_version": catalog.schema_version,
        "results": results,
    })
}

/// Hidden batch entry point used by index scripts (`pq-doctor __nist_tier`).
pub fn cli_main() -> Result<ExitCode> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("reading tier query JSON from stdin")?;
    let request: Value = serde_json::from_str(&input).context("parsing tier query JSON")?;
    let response = batch_query(&request);
    let text = serde_json::to_string(&response)?;
    std::io::stdout()
        .write_all(text.as_bytes())
        .context("writing tier results")?;
    std::io::stdout()
        .write_all(b"\n")
        .context("writing tier results")?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(namespace: &str, identifier: &str, use_: Option<&str>, as_of: &str) -> Value {
        tier(namespace, identifier, use_, as_of, &Map::new())
    }
    #[test]
    fn boundary_dates_p256_and_ed25519() {
        let p256_2027 = query(
            "certificate_key_types",
            "EC P-256",
            Some("sign"),
            "2027-12-31",
        );
        assert_eq!(p256_2027["status"], "deprecated", "{p256_2027}");
        assert_eq!(p256_2027["changes_on"], "2028-01-01");
        assert_eq!(p256_2027["changes_to"], "disallowed");
        let p256_2028 = query(
            "certificate_key_types",
            "EC P-256",
            Some("sign"),
            "2028-01-01",
        );
        assert_eq!(p256_2028["status"], "disallowed", "{p256_2028}");
        assert_eq!(p256_2028["record_id"], "ecdsa");

        let ed_2027 = query(
            "certificate_key_types",
            "Ed25519",
            Some("sign"),
            "2027-12-31",
        );
        assert_eq!(ed_2027["status"], "deprecated", "{ed_2027}");
        assert_eq!(ed_2027["changes_on"], "2028-01-01");
        assert_eq!(ed_2027["changes_to"], "disallowed");
        let ed_2028 = query(
            "certificate_key_types",
            "Ed25519",
            Some("sign"),
            "2028-01-01",
        );
        assert_eq!(ed_2028["status"], "disallowed", "{ed_2028}");
    }
    #[test]
    fn boundary_dates_p384_and_rsa_2048() {
        for identifier in ["EC P-384", "RSA-2048"] {
            let acceptable = query(
                "certificate_key_types",
                identifier,
                Some("sign"),
                "2028-12-31",
            );
            assert_eq!(
                acceptable["status"], "acceptable",
                "{identifier}: {acceptable}"
            );
            assert_eq!(acceptable["changes_on"], "2029-01-01");
            assert_eq!(acceptable["changes_to"], "deprecated");
            let deprecated = query(
                "certificate_key_types",
                identifier,
                Some("sign"),
                "2029-01-01",
            );
            assert_eq!(
                deprecated["status"], "deprecated",
                "{identifier}: {deprecated}"
            );
            assert_eq!(deprecated["changes_on"], "2033-01-01");
            assert_eq!(deprecated["changes_to"], "disallowed");
            let disallowed = query(
                "certificate_key_types",
                identifier,
                Some("sign"),
                "2033-01-01",
            );
            assert_eq!(
                disallowed["status"], "disallowed",
                "{identifier}: {disallowed}"
            );
        }
    }
    #[test]
    fn ml_kem_768_and_ml_dsa_65_acceptable_on_all_four_dates() {
        for date in ["2027-12-31", "2028-01-01", "2029-01-01", "2033-01-01"] {
            let kem = query(
                "certificate_key_types",
                "ML-KEM-768",
                Some("ke-initiate"),
                date,
            );
            assert_eq!(kem["status"], "acceptable", "{date}: {kem}");
            let dsa = query("certificate_key_types", "ML-DSA-65", Some("sign"), date);
            assert_eq!(dsa["status"], "acceptable", "{date}: {dsa}");
        }
    }
    #[test]
    fn dsa_and_ike_group_23_are_disallowed_today() {
        let dsa = query("certificate_key_types", "DSA", Some("sign"), "2026-12-31");
        assert_eq!(dsa["status"], "disallowed", "{dsa}");
        let ike23 = query("ike_groups", "23", Some("ke-initiate"), "2026-12-31");
        assert_eq!(ike23["status"], "disallowed", "{ike23}");
    }
    #[test]
    fn x25519_static_and_hybrid_classical_component() {
        let x25519 = query(
            "tls_named_groups",
            "X25519",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(x25519["status"], "not_in_nist_catalog", "{x25519}");
        let hybrid = query(
            "tls_named_groups",
            "X25519MLKEM768",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(hybrid["status"], "acceptable", "{hybrid}");
        assert_eq!(
            hybrid["classical_component"]["status"], "not_in_nist_catalog",
            "{hybrid}"
        );
    }
    #[test]
    fn missing_parameter_is_not_determined_and_never_assumed() {
        let rsa = query(
            "certificate_signature_algorithms",
            "sha256WithRSAEncryption",
            Some("sign"),
            "2026-12-31",
        );
        assert_eq!(rsa["status"], "not_determined", "{rsa}");
        assert_eq!(rsa["missing"], json!(["modulus_bits"]));
        let ecdsa = query(
            "certificate_signature_algorithms",
            "ecdsa-with-SHA256",
            Some("sign"),
            "2026-12-31",
        );
        assert_eq!(ecdsa["status"], "not_determined", "{ecdsa}");
        assert_eq!(ecdsa["missing"], json!(["curve"]));
        let gex = query(
            "ssh_kex_methods",
            "diffie-hellman-group-exchange-sha256",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(gex["status"], "not_determined", "{gex}");
        assert_eq!(gex["missing"], json!(["p_bits"]));

        let mut params = Map::new();
        params.insert("curve".into(), json!("P-256"));
        let supplied = tier(
            "certificate_signature_algorithms",
            "ecdsa-with-SHA256",
            Some("sign"),
            "2026-12-31",
            &params,
        );
        assert_eq!(supplied["status"], "deprecated", "{supplied}");
    }
    #[test]
    fn hash_combination_worse_of_algorithm_and_hash() {
        let mut params = Map::new();
        params.insert("modulus_bits".into(), json!(2048));
        let sha1 = tier(
            "certificate_signature_algorithms",
            "sha1WithRSAEncryption",
            Some("sign"),
            "2026-12-31",
            &params,
        );
        assert_eq!(sha1["status"], "disallowed", "{sha1}");

        let mut params = Map::new();
        params.insert("curve".into(), json!("P-384"));
        let ecdsa_sha224 = tier(
            "tls_signature_schemes",
            "ecdsa_sha224",
            Some("sign"),
            "2026-12-31",
            &params,
        );
        assert_eq!(ecdsa_sha224["status"], "deprecated", "{ecdsa_sha224}");
        assert_eq!(ecdsa_sha224["changes_on"], "2031-01-01", "{ecdsa_sha224}");
        assert_eq!(ecdsa_sha224["changes_to"], "disallowed");
    }
    #[test]
    fn verify_use_is_legacy_use_after_sign_is_disallowed() {
        let sign = query(
            "certificate_key_types",
            "EC P-256",
            Some("sign"),
            "2028-01-01",
        );
        assert_eq!(sign["status"], "disallowed", "{sign}");
        let verify = query(
            "certificate_key_types",
            "EC P-256",
            Some("verify"),
            "2028-01-01",
        );
        assert_eq!(verify["status"], "legacy_use", "{verify}");
    }
    #[test]
    fn namespace_collisions_are_distinct() {
        let tls23 = query("tls_named_groups", "23", Some("ke-initiate"), "2026-12-31");
        let ike23 = query("ike_groups", "23", Some("ke-initiate"), "2026-12-31");
        assert_eq!(tls23["record_id"], "ecdh");
        assert_eq!(tls23["status"], "deprecated");
        assert_eq!(ike23["record_id"], "ffdh");
        assert_eq!(ike23["status"], "disallowed");
        let tls19 = query("tls_named_groups", "19", Some("ke-initiate"), "2026-12-31");
        let ike19 = query("ike_groups", "19", Some("ke-initiate"), "2026-12-31");
        assert_eq!(tls19["status"], "disallowed");
        assert_eq!(ike19["status"], "deprecated");
    }
    #[test]
    fn no_default_use_in_catalog_namespaces_requires_caller_use() {
        let without_use = query("catalog_cyclonedx", "AES-GCM", None, "2026-12-31");
        assert_eq!(without_use["status"], "not_determined", "{without_use}");
        assert_eq!(without_use["missing"], json!(["use"]));
        let with_use = query(
            "catalog_cyclonedx",
            "AES-GCM",
            Some("encrypt"),
            "2026-12-31",
        );
        assert_eq!(with_use["status"], "acceptable", "{with_use}");
    }
    #[test]
    fn multi_record_entries_need_use_to_select_one_record() {
        let missing_use = query("catalog_oids", "1.2.840.10045.2.1", None, "2026-12-31");
        assert_eq!(missing_use["status"], "not_determined", "{missing_use}");
        assert_eq!(missing_use["candidates"], json!(["ecdh", "ecdsa", "ecmqv"]));
        let ambiguous = query(
            "catalog_oids",
            "1.2.840.10045.2.1",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(ambiguous["status"], "not_determined", "{ambiguous}");
        assert_eq!(ambiguous["candidates"], json!(["ecdh", "ecmqv"]));
        let sign = query(
            "catalog_oids",
            "1.2.840.10045.2.1",
            Some("sign"),
            "2026-12-31",
        );
        assert_eq!(sign["status"], "not_determined", "{sign}");
        assert_eq!(sign["missing"], json!(["curve"]));
        let mut params = Map::new();
        params.insert("curve".into(), json!("P-256"));
        let sign_with_curve = tier(
            "catalog_oids",
            "1.2.840.10045.2.1",
            Some("sign"),
            "2026-12-31",
            &params,
        );
        assert_eq!(sign_with_curve["record_id"], "ecdsa");
        assert_eq!(sign_with_curve["status"], "deprecated");
    }
    #[test]
    fn unknown_identifier_is_distinct_from_explicit_and_unmapped_not_in_catalog() {
        let unknown = query(
            "tls_named_groups",
            "nonsense",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(unknown["status"], "unknown_identifier", "{unknown}");
        assert_eq!(unknown["namespace"], "tls_named_groups");
        assert_eq!(unknown["identifier"], "nonsense");

        let explicit = query(
            "tls_named_groups",
            "X25519Kyber768Draft00",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(explicit["status"], "not_in_nist_catalog", "{explicit}");

        let unmapped = query(
            "tls_named_groups",
            "secp256k1",
            Some("ke-initiate"),
            "2026-12-31",
        );
        assert_eq!(unmapped["status"], "not_in_nist_catalog", "{unmapped}");
        assert!(unmapped["note"]
            .as_str()
            .unwrap_or("")
            .contains("secp256k1"));
    }
    #[test]
    fn rsa_rule_and_x931_requires() {
        for (identifier, expected) in [
            ("RSA-512", "disallowed"),
            ("RSA-2047", "disallowed"),
            ("RSA-2048", "acceptable"),
            ("RSA-7680", "acceptable"),
        ] {
            let result = query(
                "certificate_key_types",
                identifier,
                Some("sign"),
                "2026-12-31",
            );
            assert_eq!(result["status"], expected, "{identifier}: {result}");
            assert_eq!(result["record_id"], "rsassa-pss");
        }
        let x931 = query("catalog_cyclonedx", "RSA-X9.31", Some("sign"), "2026-12-31");
        assert_eq!(x931["status"], "not_determined", "{x931}");
        assert_eq!(x931["missing"], json!(["modulus_bits"]));
    }
    #[test]
    fn configure_validates_as_of_and_custom_catalog() {
        assert!(configure(Some("not-a-date"), None).is_err());
        configure(None, None).unwrap();
        let dir = std::env::temp_dir();
        let bad = dir.join(format!("pq-nist-bad-{}.json", std::process::id()));
        std::fs::write(&bad, b"{\"bad\":1}").unwrap();
        assert!(configure(None, Some(&bad)).is_err());
        let _ = std::fs::remove_file(&bad);

        let mut catalog: Value = serde_json::from_str(CATALOG_JSON).unwrap();
        catalog["dataset"]["version"] = json!("0.1.99");
        let good = dir.join(format!("pq-nist-good-{}.json", std::process::id()));
        std::fs::write(&good, serde_json::to_vec(&catalog).unwrap()).unwrap();
        configure(None, Some(&good)).unwrap();
        let tiered = tier_current(
            "tls_named_groups",
            "X25519",
            Some("ke-initiate"),
            &Map::new(),
        );
        assert_eq!(tiered["catalog_version"], "0.1.99", "{tiered}");
        configure(None, None).unwrap();
        let _ = std::fs::remove_file(&good);
    }
    #[test]
    fn valid_date_rejects_impossible_calendar_dates() {
        assert!(valid_date("2028-01-01"));
        assert!(valid_date("2028-02-29"));
        assert!(!valid_date("2026-02-31"));
        assert!(!valid_date("2027-02-29"));
        assert!(!valid_date("2026-13-01"));
        assert!(!valid_date("bad"));
    }
}
