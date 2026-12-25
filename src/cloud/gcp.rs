//! `pq-doctor cloud gcp`: the Application and proxy Network Load
//! Balancers' target HTTPS and SSL proxies, judged from their SSL policy's
//! `postQuantumKeyExchange`, Certificate Manager and Compute Engine SSL
//! certificates for the CBOM, and Cloud Storage bucket / Compute Engine disk /
//! Cloud SQL / Cloud KMS / BigQuery dataset / Cloud Spanner / Filestore /
//! Bigtable / Firestore data-at-rest and key-custody inventory (data-at-rest
//! rows are inferred: GCP encrypts data at rest with AES-256 by default, and
//! CMEK references are reported for verification).
//!
//! `postQuantumKeyExchange` is `DEFAULT`, `ENABLED` or `DEFERRED`. With
//! `DEFAULT`, or no SSL policy on the proxy, the load balancer negotiates
//! X25519MLKEM768 from October 2026; `DEFERRED` holds it off until October
//! 2027. Frontend (client to load balancer) TLS only.
//! https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls
//! https://docs.cloud.google.com/compute/docs/reference/rest/v1/sslPolicies

use anyhow::Result;
use serde_json::Value;

use super::{last, parse_time, s, Analysis, CloudCert};
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Status};
use crate::target::{Kind, Target};
use crate::tls::StartTls;

/// The gcloud CLI's JSON (`--format=json`), gathered from files or calls.
#[derive(Debug, Default)]
pub struct Data {
    /// `gcloud compute target-https-proxies list`.
    pub https_proxies: Vec<Value>,
    /// `gcloud compute target-ssl-proxies list`.
    pub ssl_proxies: Vec<Value>,
    /// `gcloud compute ssl-policies list`.
    pub policies: Vec<Value>,
    /// `gcloud compute forwarding-rules list`.
    pub rules: Vec<Value>,
    /// `gcloud compute ssl-certificates list`.
    pub ssl_certs: Vec<Value>,
    /// `gcloud certificate-manager certificates list`.
    pub cm_certs: Vec<Value>,
    /// `gcloud storage buckets list`.
    pub buckets: Vec<Value>,
    /// `gcloud compute disks list`.
    pub disks: Vec<Value>,
    /// `gcloud kms keys list` (live per location/key ring, or saved output).
    pub kms_keys: Vec<Value>,
    /// `gcloud sql instances list`.
    pub sql_instances: Vec<Value>,
    /// `gcloud bigquery datasets list`.
    pub datasets: Vec<Value>,
    /// `gcloud spanner instances list`.
    pub spanner_instances: Vec<Value>,
    /// `gcloud filestore instances list`.
    pub filestore_instances: Vec<Value>,
    /// `gcloud bigtable instances list`.
    pub bigtable_instances: Vec<Value>,
    /// `gcloud firestore databases list`.
    pub firestore_databases: Vec<Value>,
    /// `gcloud compute snapshots list`.
    pub snapshots: Vec<Value>,
    /// `gcloud alloydb clusters list`.
    pub alloydb_clusters: Vec<Value>,
    /// `--project`, `gcloud config get-value project`, or the input's URLs.
    pub project: Option<String>,
    /// Calls that failed.
    pub notes: Vec<String>,
}

/// The project in a Compute Engine URL or a resource name.
fn project_in(url: &str) -> Option<&str> {
    let rest = url.split("projects/").nth(1)?;
    rest.split('/').next().filter(|p| !p.is_empty())
}

/// The region in a regional resource's URL (`.../regions/europe-west1/...`).
fn region_in(url: &str) -> Option<&str> {
    let rest = url.split("/regions/").nth(1)?;
    rest.split('/').next().filter(|p| !p.is_empty())
}

/// `projects/P/global/sslPolicies/N`: the same resource across API versions.
fn key(url: &str) -> &str {
    url.find("projects/").map_or(url, |i| &url[i..])
}

impl Data {
    /// Add one output: a list (recognised by its items' `kind`, or their
    /// Certificate Manager names) or `gcloud config list --format=json`.
    pub fn ingest(&mut self, v: &Value) -> Result<()> {
        if let Some(p) = v.pointer("/core/project").and_then(Value::as_str) {
            self.project = Some(p.to_string());
            return Ok(());
        }
        let Some(items) = v.as_array() else {
            anyhow::bail!("not gcloud JSON pq-doctor reads: expected the output of `gcloud compute target-https-proxies list`, `target-ssl-proxies list`, `ssl-policies list`, `forwarding-rules list`, `ssl-certificates list` or `gcloud certificate-manager certificates list`, with --format=json");
        };
        for it in items {
            // Cloud KMS keys have no `kind`; identify them by their resource
            // name and purpose/version fields, from live or saved `gcloud kms
            // keys list` output.
            if s(it, "name").contains("/cryptoKeys/")
                && (it.get("purpose").is_some()
                    || it.get("versionTemplate").is_some()
                    || it.get("primary").is_some()
                    || it.get("createTime").is_some())
            {
                self.kms_keys.push(it.clone());
                if self.project.is_none() {
                    self.project = project_in(s(it, "name")).map(String::from);
                }
                continue;
            }
            if s(it, "kind") == "bigquery#dataset"
                || it.get("datasetReference").is_some()
                || it.get("defaultEncryptionConfiguration").is_some()
                || it.get("default_encryption_configuration").is_some()
            {
                if self.project.is_none() {
                    self.project = it
                        .pointer("/datasetReference/projectId")
                        .and_then(Value::as_str)
                        .map(String::from);
                }
                self.datasets.push(it.clone());
                continue;
            }
            if s(it, "kind") == "spanner#instance"
                || (s(it, "name").contains("/instances/")
                    && (it.get("config").is_some()
                        || it.get("nodeCount").is_some()
                        || it.get("processingUnits").is_some()))
            {
                if self.project.is_none() {
                    self.project = project_in(s(it, "name")).map(String::from);
                }
                self.spanner_instances.push(it.clone());
                continue;
            }
            if s(it, "kind") == "file#instance"
                || (s(it, "name").contains("/instances/")
                    && (it.get("fileShares").is_some()
                        || it.get("file_shares").is_some()
                        || it.get("tier").is_some()))
            {
                if self.project.is_none() {
                    self.project = project_in(s(it, "name")).map(String::from);
                }
                self.filestore_instances.push(it.clone());
                continue;
            }
            if s(it, "kind") == "bigtableadmin#instance"
                || (s(it, "name").contains("/instances/")
                    && (it.get("type").is_some() || it.get("instanceType").is_some())
                    && it.get("config").is_none())
            {
                if self.project.is_none() {
                    self.project = project_in(s(it, "name")).map(String::from);
                }
                self.bigtable_instances.push(it.clone());
                continue;
            }
            if s(it, "kind") == "compute#snapshot"
                || s(it, "selfLink").contains("/snapshots/")
                || s(it, "name").contains("/snapshots/")
            {
                if self.project.is_none() {
                    self.project = project_in(match s(it, "selfLink") {
                        "" => s(it, "name"),
                        l => l,
                    })
                    .map(String::from);
                }
                self.snapshots.push(it.clone());
                continue;
            }
            if s(it, "kind") == "alloydb#cluster"
                || (s(it, "name").contains("/clusters/")
                    && (it.get("databaseVersion").is_some()
                        || it.get("clusterType").is_some()
                        || it.get("automatedBackupPolicy").is_some()
                        || it.get("encryptionConfig").is_some()
                        || it.get("encryptionInfo").is_some()))
            {
                if self.project.is_none() {
                    self.project = project_in(s(it, "name")).map(String::from);
                }
                self.alloydb_clusters.push(it.clone());
                continue;
            }
            if s(it, "kind") == "firestore#database"
                || (s(it, "name").contains("/databases/")
                    && (it.get("locationId").is_some()
                        || it.get("databaseEdition").is_some()
                        || it.get("concurrencyMode").is_some()
                        || it.get("appEngineIntegrationMode").is_some()
                        || it.get("pointInTimeRecoveryEnablement").is_some()
                        || it.get("versionRetentionPeriod").is_some()
                        || it.get("earliestVersionTime").is_some()))
            {
                if self.project.is_none() {
                    self.project = project_in(s(it, "name")).map(String::from);
                }
                self.firestore_databases.push(it.clone());
                continue;
            }
            let kind = s(it, "kind");
            let into = match kind {
                "compute#targetHttpsProxy" => &mut self.https_proxies,
                "compute#targetSslProxy" => &mut self.ssl_proxies,
                "compute#sslPolicy" => &mut self.policies,
                "compute#forwardingRule" => &mut self.rules,
                "compute#sslCertificate" => &mut self.ssl_certs,
                "compute#disk" => &mut self.disks,
                "storage#bucket" => &mut self.buckets,
                "sql#instance" => &mut self.sql_instances,
                "" if s(it, "name").contains("/certificates/") => &mut self.cm_certs,
                "" if it.get("databaseVersion").is_some() && it.get("settings").is_some() => {
                    &mut self.sql_instances
                }
                "" if it.get("storageClass").is_some()
                    || it.get("storage_class").is_some()
                    || it.get("timeCreated").is_some()
                    || it.get("time_created").is_some()
                    || s(it, "name").contains("/buckets/") =>
                {
                    &mut self.buckets
                }
                // Other gcloud lists (target HTTP proxies, URL maps, etc.): nothing to judge.
                k if k.starts_with("compute#") => continue,
                _ => anyhow::bail!("not a gcloud list pq-doctor reads (item without a known kind)"),
            };
            into.push(it.clone());
            if self.project.is_none() {
                let link = match s(it, "selfLink") {
                    "" => s(it, "name"),
                    l => l,
                };
                self.project = project_in(link).map(String::from);
            }
        }
        Ok(())
    }
}

/// 2026-10-01, 2026-11-01, 2027-11-01, Unix seconds.
const OCT_2026: i64 = 1_790_812_800;
const NOV_2026: i64 = 1_793_491_200;
const NOV_2027: i64 = 1_825_027_200;

/// The verdict for a `postQuantumKeyExchange` value (`""`: no SSL policy,
/// or the field left out, which is `DEFAULT`) at `now`.
pub fn pq_setting(value: &str, now: i64) -> (Status, String) {
    match value {
        "" | "DEFAULT" => {
            if now >= NOV_2026 {
                (Status::Pq, "post-quantum key exchange DEFAULT: X25519MLKEM768 on TLS 1.3, on by default since October 2026".into())
            } else if now >= OCT_2026 {
                (Status::Unknown, "post-quantum key exchange DEFAULT: X25519MLKEM768 turns on by default during October 2026".into())
            } else {
                (Status::NotPq, "post-quantum key exchange DEFAULT: off until October 2026, when it turns on by default".into())
            }
        }
        "ENABLED" => (
            Status::Pq,
            "post-quantum key exchange ENABLED: X25519MLKEM768 on TLS 1.3".into(),
        ),
        "DEFERRED" if now >= NOV_2027 => (
            Status::Pq,
            "post-quantum key exchange DEFERRED: on again since October 2027".into(),
        ),
        "DEFERRED" => (
            Status::NotPq,
            "post-quantum key exchange DEFERRED: X25519MLKEM768 is held off until October 2027"
                .into(),
        ),
        other => (
            Status::Unknown,
            format!("post-quantum key exchange {other}: a value pq-doctor doesn't know"),
        ),
    }
}

/// Grade a Cloud KMS algorithm for key-custody/PQ readiness.
fn gcp_kms_algorithm(alg: &str) -> (Status, &'static str) {
    let u = alg.to_ascii_uppercase();
    if u.contains("ML_DSA")
        || u.contains("ML-DSA")
        || u.contains("ML_KEM")
        || u.contains("ML-KEM")
        || u.contains("SLH")
        || u.starts_with("PQ_")
    {
        (
            Status::Pq,
            "post-quantum key algorithm; verify usage and custody",
        )
    } else if u.contains("GOOGLE_SYMMETRIC_ENCRYPTION")
        || u.contains("AES_256")
        || u.contains("AES256")
        || u.contains("HMAC_SHA256")
        || u.contains("HMAC_256")
        || u.contains("HMAC_384")
        || u.contains("HMAC_512")
    {
        (
            Status::Pq,
            "symmetric 256-bit key; PQ-ready against Grover for encryption/MAC use (not an asymmetric signature or key-exchange key)",
        )
    } else if u.contains("AES_128") || u.contains("AES128") || u.contains("HMAC_224") {
        (
            Status::Partial,
            "symmetric key below 256-bit; prefer a 256-bit key for quantum margin",
        )
    } else if u.starts_with("RSA_")
        || u.starts_with("EC_SIGN")
        || u.starts_with("EC_DECRYPT")
        || u.contains("RSA_DECRYPT")
        || u.contains("RSA_SIGN")
    {
        (
            Status::NotPq,
            "classical asymmetric key; migrate signing to ML-DSA and key establishment/wrapping to ML-KEM where supported, or use a symmetric AES-256 key for encryption at rest",
        )
    } else if alg.is_empty() {
        (
            Status::Info,
            "key algorithm is missing from the input; verify the Cloud KMS key version algorithm",
        )
    } else {
        (
            Status::Info,
            "key algorithm is not classified; verify its quantum readiness",
        )
    }
}

/// Judge every target HTTPS/SSL proxy; list the certificates.
pub fn analyse(d: &Data, now: i64) -> Analysis {
    let mut a = Analysis::default();
    a.notes.extend(d.notes.iter().cloned());
    let policy = |url: &str| {
        d.policies
            .iter()
            .find(|p| key(s(p, "selfLink")) == key(url))
    };
    let mut proxies: Vec<(&str, &Value)> = d
        .https_proxies
        .iter()
        .map(|p| ("HTTPS", p))
        .chain(d.ssl_proxies.iter().map(|p| ("SSL", p)))
        .collect();
    proxies.sort_by_key(|(kind, p)| (s(p, "name").to_string(), *kind));
    for (kind, p) in proxies {
        let name = s(p, "name");
        a.names.insert(name.to_string());
        let link = s(p, "selfLink");
        let region = region_in(link);
        let policy_url = s(p, "sslPolicy");
        let pol = (!policy_url.is_empty())
            .then(|| policy(policy_url))
            .flatten();
        let (value, policy_desc) = match (policy_url, pol) {
            ("", _) => ("", "no SSL policy (Google's default)".to_string()),
            (url, None) => {
                a.notes.push(format!(
                    "SSL policy {} of proxy {name} wasn't in the input (`gcloud compute ssl-policies list`).",
                    last(url)
                ));
                ("?", format!("SSL policy {}", last(url)))
            }
            (url, Some(pol)) => {
                a.names.insert(last(url).to_string());
                let v = match s(pol, "postQuantumKeyExchange") {
                    "" => "DEFAULT",
                    v => v,
                };
                (
                    v,
                    format!(
                        "SSL policy {}{} ({}, TLS {} minimum)",
                        last(url),
                        region_in(url)
                            .map(|r| format!(" in {r}"))
                            .unwrap_or_default(),
                        match s(pol, "profile") {
                            "" => "COMPATIBLE",
                            p => p,
                        },
                        match s(pol, "minTlsVersion") {
                            "" => "1.0".to_string(),
                            v => v.trim_start_matches("TLS_").replace('_', "."),
                        }
                    ),
                )
            }
        };
        let (status, why) = if value == "?" {
            (
                Status::Unknown,
                "its post-quantum setting wasn't in the input".to_string(),
            )
        } else {
            pq_setting(value, now)
        };
        // The forwarding rules in front of the proxy.
        let mut fronts = vec![];
        for r in d.rules.iter().filter(|r| key(s(r, "target")) == key(link)) {
            let ip = s(r, "IPAddress");
            let port = s(r, "portRange")
                .split('-')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .or_else(|| {
                    r.get("ports")
                        .and_then(Value::as_array)
                        .and_then(|p| p.first())
                        .and_then(Value::as_str)
                        .and_then(|p| p.parse().ok())
                })
                .unwrap_or(443);
            let scheme = s(r, "loadBalancingScheme");
            fronts.push(format!("{ip}:{port} {scheme}"));
            if !ip.is_empty() && scheme.starts_with("EXTERNAL") {
                let mut t = Target::new(Kind::Tls(StartTls::None), ip, port);
                t.label = Some(format!("{kind} proxy {name}"));
                a.targets.push(t);
            }
        }
        let mut detail = format!("{policy_desc}: {why}");
        if !fronts.is_empty() {
            detail.push_str(&format!("; serves {}", fronts.join(", ")));
        }
        if status != Status::Unknown {
            detail.push_str(" (inferred)");
        }
        a.rows.push(
            Finding::new(
                format!(
                    "{kind} proxy {name}{} TLS policy",
                    region.map(|r| format!(" ({r})")).unwrap_or_default()
                ),
                status,
                detail,
            )
            .with_check("gcp-ssl-policy"),
        );
    }
    if d.https_proxies.is_empty() && d.ssl_proxies.is_empty() && !d.policies.is_empty() {
        a.notes.push("SSL policies but no target proxies in the input: add `gcloud compute target-https-proxies list` and `target-ssl-proxies list` output.".into());
    }

    for c in &d.ssl_certs {
        let name = s(c, "name");
        a.names.insert(name.to_string());
        let domains: Vec<String> = c
            .pointer("/managed/domains")
            .or_else(|| c.get("subjectAlternativeNames"))
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let mut cert = CloudCert {
            provider: "gcp-compute".into(),
            id: s(c, "selfLink").to_string(),
            domain: domains.first().cloned().unwrap_or_else(|| name.to_string()),
            sans: domains.iter().skip(1).cloned().collect(),
            not_after_unix: c.get("expireTime").and_then(parse_time),
            state: c
                .pointer("/managed/status")
                .and_then(Value::as_str)
                .map(String::from),
            ..Default::default()
        };
        cert.fill_from_pem(s(c, "certificate"));
        a.rows.push(cert.finding("Compute SSL", now));
    }
    for c in &d.cm_certs {
        let full = s(c, "name");
        a.names.insert(last(full).to_string());
        let domains: Vec<String> = c
            .get("sanDnsnames")
            .or_else(|| c.pointer("/managed/domains"))
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let mut cert = CloudCert {
            provider: "gcp-certificate-manager".into(),
            id: full.to_string(),
            domain: domains
                .first()
                .cloned()
                .unwrap_or_else(|| last(full).to_string()),
            sans: domains.iter().skip(1).cloned().collect(),
            not_after_unix: c.get("expireTime").and_then(parse_time),
            state: c
                .pointer("/managed/state")
                .and_then(Value::as_str)
                .map(String::from),
            ..Default::default()
        };
        cert.fill_from_pem(s(c, "pemCertificate"));
        a.rows.push(cert.finding("Certificate Manager", now));
    }
    let mut buckets: Vec<&Value> = d.buckets.iter().collect();
    buckets.sort_by_key(|b| {
        let n = s(b, "name");
        last(n).to_string()
    });
    for b in buckets {
        let raw_name = s(b, "name");
        let name = if raw_name.is_empty() {
            s(b, "bucket").to_string()
        } else {
            last(raw_name).to_string()
        };
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.clone());
        let cmek = [
            "/encryption/defaultKmsKeyName",
            "/encryption/defaultKmsKey",
            "/encryption/default_kms_key_name",
            "/encryption/default_kms_key",
        ]
        .iter()
        .find_map(|p| b.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let location = s(b, "location");
        let at = if location.is_empty() {
            String::new()
        } else {
            format!(" in {location}")
        };
        let detail = match cmek {
            Some(k) => format!(
                "Cloud Storage bucket {name}{at}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                last(k)
            ),
            None => format!(
                "Cloud Storage bucket {name}{at}: Google Cloud Storage encrypts data at rest with AES-256 using Google-managed keys by default; verify bucket permissions, retention and key custody (inferred)"
            ),
        };
        if let Some(k) = cmek {
            a.names.insert(last(k).to_string());
        }
        a.rows.push(
            Finding::new(format!("Cloud Storage bucket {name}"), Status::Pq, detail)
                .with_check("gcp-bucket-encryption"),
        );
    }

    let mut disks: Vec<&Value> = d.disks.iter().collect();
    disks.sort_by_key(|x| s(x, "name").to_string());
    for disk in disks {
        let name = s(disk, "name");
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.to_string());
        let zone = s(disk, "zone");
        let z = if zone.is_empty() {
            String::new()
        } else {
            format!(" in {}", last(zone))
        };
        let key = [
            "/diskEncryptionKey/kmsKeyName",
            "/disk_encryption_key/kms_key_name",
        ]
        .iter()
        .find_map(|p| disk.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let detail = match key {
            Some(k) => format!(
                "Compute Engine disk {name}{z}: encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                last(k)
            ),
            None => format!(
                "Compute Engine disk {name}{z}: encrypted at rest with AES-256 using Google-managed keys by default; verify snapshot encryption and key custody (inferred)"
            ),
        };
        if let Some(k) = key {
            a.names.insert(last(k).to_string());
        }
        a.rows.push(
            Finding::new(format!("Compute Engine disk {name}"), Status::Pq, detail)
                .with_check("gcp-disk-encryption"),
        );
    }

    let mut kms_keys: Vec<&Value> = d.kms_keys.iter().collect();
    kms_keys.sort_by_key(|k| s(k, "name").to_string());
    for item in kms_keys {
        let full = s(item, "name");
        let name = last(full);
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.to_string());
        let algorithm = item
            .pointer("/versionTemplate/algorithm")
            .or_else(|| item.pointer("/primary/algorithm"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let purpose = s(item, "purpose");
        let state = item
            .pointer("/primary/state")
            .and_then(Value::as_str)
            .unwrap_or("");
        let rotation = s(item, "rotationPeriod");
        let next_rotation = item.get("nextRotationTime").and_then(parse_time);
        let (status, verdict) = gcp_kms_algorithm(algorithm);
        let mut parts = Vec::new();
        parts.push(format!(
            "algorithm {}",
            if algorithm.is_empty() {
                "missing"
            } else {
                algorithm
            }
        ));
        if !purpose.is_empty() {
            parts.push(format!("purpose {purpose}"));
        }
        if !state.is_empty() {
            parts.push(format!("primary state {state}"));
        }
        if !rotation.is_empty() {
            parts.push(format!("rotation period {rotation}"));
        }
        if let Some(t) = next_rotation {
            let days = (t - now).div_euclid(86_400);
            parts.push(format!(
                "next rotation {} ({days} days)",
                crate::cert::rfc3339(t).get(..10).unwrap_or("")
            ));
        }
        let detail = format!(
            "Cloud KMS key {name}: {}: {verdict} (inferred from Cloud KMS metadata; no key material is read and rotation/custody are only as reported)",
            parts.join(", ")
        );
        a.rows.push(
            Finding::new(format!("Cloud KMS key {name}"), status, detail).with_check("gcp-kms-key"),
        );
    }

    let mut sql_instances: Vec<&Value> = d.sql_instances.iter().collect();
    sql_instances.sort_by_key(|x| s(x, "name").to_string());
    for item in sql_instances {
        let name = s(item, "name");
        if name.is_empty() {
            continue;
        }
        let name = last(name).to_string();
        a.names.insert(name.clone());
        let version = s(item, "databaseVersion");
        let kms = item
            .pointer("/diskEncryptionConfiguration/kmsKeyName")
            .or_else(|| item.pointer("/settings/diskEncryptionConfiguration/kmsKeyName"))
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty());
        let detail = match kms {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "Cloud SQL instance {name}{}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    if version.is_empty() { String::new() } else { format!(" ({version})") },
                    last(k)
                )
            }
            None => format!(
                "Cloud SQL instance {name}{}: Google Cloud SQL encrypts data at rest with AES-256 using Google-managed keys by default; verify backups, key custody and CMEK if required (inferred)",
                if version.is_empty() { String::new() } else { format!(" ({version})") }
            ),
        };
        a.rows.push(
            Finding::new(format!("Cloud SQL instance {name}"), Status::Pq, detail)
                .with_check("gcp-cloudsql-encryption"),
        );
    }

    let mut datasets: Vec<&Value> = d.datasets.iter().collect();
    datasets.sort_by_key(|x| {
        let id = x
            .pointer("/datasetReference/datasetId")
            .and_then(Value::as_str)
            .unwrap_or("");
        if id.is_empty() {
            s(x, "name").rsplit('/').next().unwrap_or("").to_string()
        } else {
            id.to_string()
        }
    });
    for item in datasets {
        let ref_id = item
            .pointer("/datasetReference/datasetId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = if ref_id.is_empty() {
            s(item, "name").rsplit('/').next().unwrap_or("").to_string()
        } else {
            ref_id.to_string()
        };
        if name.is_empty() {
            continue;
        }
        let location = s(item, "location");
        let at = if location.is_empty() {
            String::new()
        } else {
            format!(" in {location}")
        };
        let cmek = [
            "/defaultEncryptionConfiguration/kmsKeyName",
            "/defaultEncryptionConfiguration/kms_key_name",
            "/default_encryption_configuration/kms_key_name",
            "/defaultEncryptionConfiguration/kmsKey",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        a.names.insert(name.clone());
        let detail = match cmek {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "BigQuery dataset {name}{at}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    last(k)
                )
            }
            None => format!(
                "BigQuery dataset {name}{at}: BigQuery encrypts data at rest with AES-256 using Google-managed keys by default; verify shared dataset permissions, retention and key custody (inferred)"
            ),
        };
        a.rows.push(
            Finding::new(format!("BigQuery dataset {name}"), Status::Pq, detail)
                .with_check("gcp-bigquery-encryption"),
        );
    }

    let mut spanner: Vec<&Value> = d.spanner_instances.iter().collect();
    spanner.sort_by_key(|x| s(x, "name").to_string());
    for item in spanner {
        let full = s(item, "name");
        let mut name = last(full).to_string();
        if name.is_empty() {
            let display = s(item, "displayName");
            if display.is_empty() {
                continue;
            }
            name = display.to_string();
        }
        let display = s(item, "displayName");
        let config = last(s(item, "config"));
        let where_ = if config.is_empty() {
            String::new()
        } else {
            format!(" in {config}")
        };
        let state = s(item, "state");
        let state_s = if state.is_empty() {
            String::new()
        } else {
            format!(", state {state}")
        };
        let cmek = [
            "/encryptionConfig/kmsKeyName",
            "/encryptionConfig/kms_key_name",
            "/encryptionConfigs/0/kmsKeyName",
            "/encryptionConfigs/0/kms_key_name",
            "/encryption_config/kms_key_name",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        a.names.insert(name.clone());
        if !display.is_empty() {
            a.names.insert(display.to_string());
        }
        let detail = match cmek {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "Cloud Spanner instance {name}{where_}{state_s}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    last(k)
                )
            }
            None => format!(
                "Cloud Spanner instance {name}{where_}{state_s}: Spanner encrypts data at rest with AES-256 using Google-managed keys by default; verify backups, key custody and CMEK if required (inferred)"
            ),
        };
        a.rows.push(
            Finding::new(format!("Cloud Spanner instance {name}"), Status::Pq, detail)
                .with_check("gcp-spanner-encryption"),
        );
    }

    let mut filestore: Vec<&Value> = d.filestore_instances.iter().collect();
    filestore.sort_by_key(|x| s(x, "name").to_string());
    for item in filestore {
        let full = s(item, "name");
        let name = last(full).to_string();
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.clone());
        let location = full
            .split("/locations/")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or("");
        let tier = s(item, "tier");
        let mut parts = Vec::new();
        if !location.is_empty() {
            parts.push(format!("in {location}"));
        }
        if !tier.is_empty() {
            parts.push(format!("tier {tier}"));
        }
        let at = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        let cmek = [
            "/kmsKeyName",
            "/kms_key_name",
            "/encryptionConfig/kmsKeyName",
            "/encryption_config/kms_key_name",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let detail = match cmek {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "Filestore instance {name}{at}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    last(k)
                )
            }
            None => format!(
                "Filestore instance {name}{at}: Filestore encrypts data at rest with AES-256 using Google-managed keys by default; verify backups, key custody and CMEK if required (inferred)"
            ),
        };
        a.rows.push(
            Finding::new(format!("Filestore instance {name}"), Status::Pq, detail)
                .with_check("gcp-filestore-encryption"),
        );
    }

    let mut bigtable: Vec<&Value> = d.bigtable_instances.iter().collect();
    bigtable.sort_by_key(|x| s(x, "name").to_string());
    for item in bigtable {
        let full = s(item, "name");
        let mut name = last(full).to_string();
        if name.is_empty() {
            name = s(item, "displayName").to_string();
        }
        if name.is_empty() {
            continue;
        }
        let display = s(item, "displayName");
        let state = s(item, "state");
        let instance_type = match (s(item, "type"), s(item, "instanceType")) {
            ("", b) => b,
            (a, _) => a,
        };
        a.names.insert(name.clone());
        if !display.is_empty() {
            a.names.insert(display.to_string());
        }
        let mut parts = Vec::new();
        if !instance_type.is_empty() {
            parts.push(format!("type {instance_type}"));
        }
        if !state.is_empty() {
            parts.push(format!("state {state}"));
        }
        let at = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        let cmek = [
            "/encryptionConfig/kmsKeyName",
            "/encryptionConfig/kms_key_name",
            "/encryptionConfigs/0/kmsKeyName",
            "/encryptionConfigs/0/kms_key_name",
            "/encryption_config/kms_key_name",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let detail = match cmek {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "Bigtable instance {name}{at}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    last(k)
                )
            }
            None => format!(
                "Bigtable instance {name}{at}: Bigtable encrypts data at rest with AES-256 using Google-managed keys by default; verify backups, key custody and CMEK if required (inferred)"
            ),
        };
        a.rows.push(
            Finding::new(format!("Bigtable instance {name}"), Status::Pq, detail)
                .with_check("gcp-bigtable-encryption"),
        );
    }

    let mut firestore: Vec<&Value> = d.firestore_databases.iter().collect();
    firestore.sort_by_key(|x| s(x, "name").to_string());
    for item in firestore {
        let full = s(item, "name");
        let name = last(full).to_string();
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.clone());
        let location = s(item, "locationId");
        let edition = s(item, "databaseEdition");
        let mut parts = Vec::new();
        if !location.is_empty() {
            parts.push(format!("location {location}"));
        }
        if !edition.is_empty() {
            parts.push(format!("edition {edition}"));
        }
        let at = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        let cmek = [
            "/cmekConfig/kmsKeyName",
            "/cmek_config/kms_key_name",
            "/defaultEncryptionConfiguration/kmsKeyName",
            "/defaultEncryptionConfiguration/kms_key_name",
            "/encryptionConfig/kmsKeyName",
            "/encryptionConfig/kms_key_name",
            "/kmsKeyName",
            "/kms_key_name",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let detail = match cmek {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "Firestore database {name}{at}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    last(k)
                )
            }
            None => format!(
                "Firestore database {name}{at}: Firestore encrypts data at rest with AES-256 using Google-managed keys by default; verify backups, key custody and CMEK if required (inferred)"
            ),
        };
        a.rows.push(
            Finding::new(format!("Firestore database {name}"), Status::Pq, detail)
                .with_check("gcp-firestore-encryption"),
        );
    }

    let mut snapshots: Vec<&Value> = d.snapshots.iter().collect();
    snapshots.sort_by_key(|x| s(x, "name").to_string());
    for item in snapshots {
        let full = s(item, "name");
        let name = last(full).to_string();
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.clone());
        let zone = s(item, "zone");
        let z = if zone.is_empty() {
            String::new()
        } else {
            format!(" in {}", last(zone))
        };
        let key = [
            "/snapshotEncryptionKey/kmsKeyName",
            "/snapshot_encryption_key/kms_key_name",
            "/snapshotEncryptionKey/kmsKey",
            "/kmsKeyName",
            "/kms_key_name",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let detail = match key {
            Some(k) => {
                a.names.insert(last(k).to_string());
                format!(
                    "Compute Engine snapshot {name}{z}: encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                    last(k)
                )
            }
            None => format!(
                "Compute Engine snapshot {name}{z}: encrypted at rest with AES-256 using Google-managed keys by default; verify key custody and CMEK if required (inferred)"
            ),
        };
        a.rows.push(
            Finding::new(
                format!("Compute Engine snapshot {name}"),
                Status::Pq,
                detail,
            )
            .with_check("gcp-snapshot-encryption"),
        );
    }

    let mut alloydb: Vec<&Value> = d.alloydb_clusters.iter().collect();
    alloydb.sort_by_key(|x| s(x, "name").to_string());
    for item in alloydb {
        let full = s(item, "name");
        let name = last(full).to_string();
        if name.is_empty() {
            continue;
        }
        a.names.insert(name.clone());
        let location = full
            .split("/locations/")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or("");
        let db_version = s(item, "databaseVersion");
        let state = s(item, "state");
        let cluster_type = s(item, "clusterType");
        let mut parts = Vec::new();
        if !location.is_empty() {
            parts.push(format!("in {location}"));
        }
        if !cluster_type.is_empty() {
            parts.push(format!("type {cluster_type}"));
        }
        if !db_version.is_empty() {
            parts.push(format!("version {db_version}"));
        }
        if !state.is_empty() {
            parts.push(format!("state {state}"));
        }
        let at = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        let cmek = [
            "/encryptionConfig/kmsKeyName",
            "/encryptionConfig/kms_key_name",
            "/encryption_config/kms_key_name",
            "/encryptionInfo/kmsKeyVersions/0",
            "/encryption_info/kms_key_versions/0",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .filter(|k| !k.is_empty());
        let enc_type = [
            "/encryptionInfo/encryptionType",
            "/encryption_info/encryption_type",
        ]
        .iter()
        .find_map(|p| item.pointer(p).and_then(Value::as_str))
        .unwrap_or("");
        let (status, detail) = match cmek {
            Some(k) => {
                a.names.insert(last(k).to_string());
                (
                    Status::Pq,
                    format!(
                        "AlloyDB cluster {name}{at}: data is encrypted at rest with AES-256; CMEK {} is configured, verify the Cloud KMS key algorithm, custody and rotation (inferred)",
                        last(k)
                    ),
                )
            }
            None if enc_type.to_ascii_uppercase().contains("CUSTOMER") => (
                Status::Info,
                format!(
                    "AlloyDB cluster {name}{at}: encryptionType {enc_type} reports customer-managed encryption but the KMS key is missing from the input; verify the Cloud KMS key algorithm, custody and rotation (inferred)"
                ),
            ),
            None => (
                Status::Pq,
                format!(
                    "AlloyDB cluster {name}{at}: AlloyDB encrypts data at rest with AES-256 using Google-managed keys by default; verify backups, key custody and CMEK if required (inferred)"
                ),
            ),
        };
        a.rows.push(
            Finding::new(format!("AlloyDB cluster {name}"), status, detail)
                .with_check("gcp-alloydb-encryption"),
        );
    }

    if let Some(p) = &d.project {
        a.names.insert(p.clone());
    }
    a.account = d.project.clone();
    a
}

/// The `gcp-ssl-policy` row's fix.
pub fn remedy(f: &Finding) -> Option<Remedy> {
    if f.check != "gcp-ssl-policy" || f.status != Status::NotPq {
        return None;
    }
    let (kind, rest) = f.layer.split_once(" proxy ")?;
    let proxy = rest.split(' ').next().unwrap_or("<proxy>");
    let region = f
        .layer
        .split_once(" (")
        .and_then(|(_, r)| r.split(')').next());
    let scope = region
        .map(|r| format!(" --region {r}"))
        .unwrap_or_else(|| " --global".into());
    let proxies = if kind == "SSL" {
        "target-ssl-proxies"
    } else {
        "target-https-proxies"
    };
    let steps = match f.detail.strip_prefix("SSL policy ") {
        Some(rest) => {
            let name = rest.split([' ', ':']).next().unwrap_or("<policy>");
            vec![Step {
                text: "Turn post-quantum key exchange on in the proxy's SSL policy (every proxy using the policy gets it):".into(),
                code: Some(format!(
                    "gcloud compute ssl-policies update {name}{scope} --post-quantum-key-exchange=ENABLED"
                )),
            }]
        }
        None => vec![
            Step {
                text: "Create an SSL policy with post-quantum key exchange on (pick the profile and minimum TLS version you need):".into(),
                code: Some(format!(
                    "gcloud compute ssl-policies create pq-modern{scope} --profile MODERN --min-tls-version 1.2 --post-quantum-key-exchange=ENABLED"
                )),
            },
            Step {
                text: "Attach it to the proxy:".into(),
                code: Some(format!(
                    "gcloud compute {proxies} update {proxy}{scope} --ssl-policy pq-modern"
                )),
            },
        ],
    };
    let mut steps = steps;
    steps.push(Step {
        text: "Only TLS 1.3 clients that offer X25519MLKEM768 use it; others are unaffected. https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls".into(),
        code: None,
    });
    Some(Remedy {
        summary: "The load balancer holds post-quantum key exchange off: set the SSL policy's post-quantum key exchange to ENABLED.".into(),
        steps,
        verify: Some("pq-doctor cloud gcp --online".into()),
    })
}

/// The hosts gcloud contacts.
pub const API_HOSTS: [&str; 11] = [
    "compute.googleapis.com",
    "certificatemanager.googleapis.com",
    "storage.googleapis.com",
    "sqladmin.googleapis.com",
    "cloudkms.googleapis.com",
    "bigquery.googleapis.com",
    "spanner.googleapis.com",
    "file.googleapis.com",
    "bigtableadmin.googleapis.com",
    "firestore.googleapis.com",
    "alloydb.googleapis.com",
];

/// The project gcloud will use: `--project`, else
/// `gcloud config get-value project` (a local read).
pub fn project(flag: Option<&str>) -> Result<String> {
    if let Some(p) = flag.filter(|p| !p.is_empty()) {
        return Ok(p.to_string());
    }
    let out = std::process::Command::new("gcloud")
        .args(["config", "get-value", "project"])
        .output()
        .map_err(|e| {
            anyhow::anyhow!(
                "running `gcloud` (is the Google Cloud CLI installed and on PATH?): {e}"
            )
        })?;
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if p.is_empty() || p == "(unset)" {
        anyhow::bail!(
            "no Google Cloud project: pass --project, or `gcloud config set project <id>`"
        );
    }
    Ok(p)
}

/// The read-only gcloud lists `fetch` runs, without the project and format flags.
pub const LISTS: [&[&str]; 16] = [
    &["compute", "target-https-proxies", "list"],
    &["compute", "target-ssl-proxies", "list"],
    &["compute", "ssl-policies", "list"],
    &["compute", "forwarding-rules", "list"],
    &["compute", "ssl-certificates", "list"],
    &["certificate-manager", "certificates", "list"],
    &["storage", "buckets", "list"],
    &["compute", "disks", "list"],
    &["compute", "snapshots", "list"],
    &["sql", "instances", "list"],
    &["bigquery", "datasets", "list"],
    &["spanner", "instances", "list"],
    &["filestore", "instances", "list"],
    &["bigtable", "instances", "list"],
    &["firestore", "databases", "list"],
    &["alloydb", "clusters", "list"],
];

/// Most Cloud KMS locations/key rings enumerated live in one run.
const MAX_KMS_LOCATIONS: usize = 100;
const MAX_KMS_KEYRINGS: usize = 500;

fn kms_location_id(v: &Value) -> Option<String> {
    let id = s(v, "locationId");
    if !id.is_empty() {
        return Some(id.to_string());
    }
    let name = s(v, "name");
    name.split("/locations/")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .filter(|x| !x.is_empty())
        .map(str::to_string)
}

fn kms_keyring_id(v: &Value) -> Option<String> {
    let name = s(v, "name");
    if !name.contains("/keyRings/") {
        return None;
    }
    name.rsplit('/')
        .next()
        .filter(|x| !x.is_empty())
        .map(str::to_string)
}

/// Enumerate Cloud KMS keys live: locations, then key rings per location,
/// then keys per key ring. Failures become notes; the rest of the cloud
/// report still runs.
fn fetch_kms(d: &mut Data, project: &str, run: &dyn Fn(&[&str]) -> Result<Value>) {
    let pflag = format!("--project={project}");
    let args = ["kms", "locations", "list", pflag.as_str(), "--format=json"];
    let locations_v = match run(&args) {
        Ok(v) => v,
        Err(e) => {
            d.notes.push(format!(
                "gcloud kms locations list failed (Cloud KMS API disabled or missing permission): {e}"
            ));
            return;
        }
    };
    let mut locations: Vec<String> = locations_v
        .as_array()
        .map(|a| a.iter().filter_map(kms_location_id).collect())
        .unwrap_or_default();
    locations.sort();
    locations.dedup();
    if locations.len() > MAX_KMS_LOCATIONS {
        d.notes.push(format!(
            "Cloud KMS enumeration stopped after {MAX_KMS_LOCATIONS} locations; include saved gcloud kms keys list JSON for the rest."
        ));
        locations.truncate(MAX_KMS_LOCATIONS);
    }
    let mut rings_seen = 0usize;
    for loc in locations {
        let lflag = format!("--location={loc}");
        let args = [
            "kms",
            "keyrings",
            "list",
            lflag.as_str(),
            pflag.as_str(),
            "--format=json",
        ];
        crate::progress::step(format!("gcloud kms keyrings list --location={loc}"));
        let rings_v = match run(&args) {
            Ok(v) => v,
            Err(e) => {
                d.notes.push(format!(
                    "gcloud kms keyrings list --location={loc} failed: {e}"
                ));
                continue;
            }
        };
        let mut rings: Vec<String> = rings_v
            .as_array()
            .map(|a| a.iter().filter_map(kms_keyring_id).collect())
            .unwrap_or_default();
        rings.sort();
        rings.dedup();
        for ring in rings {
            if rings_seen >= MAX_KMS_KEYRINGS {
                d.notes.push(format!(
                    "Cloud KMS enumeration stopped after {MAX_KMS_KEYRINGS} key rings; include saved gcloud kms keys list JSON for the rest."
                ));
                return;
            }
            rings_seen += 1;
            let kflag = format!("--keyring={ring}");
            let args = [
                "kms",
                "keys",
                "list",
                lflag.as_str(),
                kflag.as_str(),
                pflag.as_str(),
                "--format=json",
            ];
            crate::progress::step(format!(
                "gcloud kms keys list --location={loc} --keyring={ring}"
            ));
            match run(&args) {
                Ok(v) => match d.ingest(&v) {
                    Ok(()) => {}
                    Err(e) => d.notes.push(format!(
                        "gcloud kms keys list --location={loc} --keyring={ring}: {e}"
                    )),
                },
                Err(e) => d.notes.push(format!(
                    "gcloud kms keys list --location={loc} --keyring={ring} failed: {e}"
                )),
            }
        }
    }
}

/// Gather everything through gcloud. The first list failing (no
/// credentials, no access) stops the run; later ones become notes (the
/// Certificate Manager or Cloud KMS API may not be enabled).
pub fn fetch(project: &str) -> Result<Data> {
    super::record(
        API_HOSTS.iter().map(|h| h.to_string()),
        "cloud gcp: Google Cloud API, called by gcloud",
    );
    let mut d = Data {
        project: Some(project.to_string()),
        ..Default::default()
    };
    let pflag = format!("--project={project}");
    for (i, l) in LISTS.iter().enumerate() {
        crate::progress::step(format!("gcloud {}", l.join(" ")));
        let mut args = l.to_vec();
        args.extend([pflag.as_str(), "--format=json"]);
        match super::run("gcloud", &args) {
            Ok(v) => d.ingest(&v)?,
            Err(e) if i == 0 => return Err(e),
            Err(e) => d.notes.push(format!("gcloud {} failed: {e}", l.join(" "))),
        }
    }
    crate::progress::step("gcloud kms locations list");
    fetch_kms(&mut d, project, &|args| super::run("gcloud", args));
    d.project = Some(project.to_string());
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(name: &str) -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cloud/gcp")
            .join(name);
        serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
    }

    fn data() -> Data {
        let mut d = Data::default();
        for f in [
            "compute-target-https-proxies-list.json",
            "compute-target-ssl-proxies-list.json",
            "compute-ssl-policies-list.json",
            "compute-forwarding-rules-list.json",
            "compute-ssl-certificates-list.json",
            "certificate-manager-certificates-list.json",
            "storage-buckets-list.json",
            "compute-disks-list.json",
            "kms-keys-list.json",
            "sql-instances-list.json",
            "bigquery-datasets-list.json",
            "spanner-instances-list.json",
            "filestore-instances-list.json",
            "bigtable-instances-list.json",
            "firestore-databases-list.json",
            "compute-snapshots-list.json",
            "alloydb-clusters-list.json",
        ] {
            d.ingest(&fixture(f)).unwrap();
        }
        d
    }

    const NOW: i64 = 1_796_489_003; // 2026-12-06

    #[test]
    fn dates() {
        assert_eq!(parse_time(&json!("2026-10-01")), Some(OCT_2026));
        assert_eq!(parse_time(&json!("2026-11-01")), Some(NOV_2026));
        assert_eq!(parse_time(&json!("2027-11-01")), Some(NOV_2027));
    }

    #[test]
    fn the_setting_over_time() {
        assert_eq!(pq_setting("", NOW).0, Status::Pq);
        assert_eq!(pq_setting("DEFAULT", OCT_2026 - 1).0, Status::NotPq);
        assert_eq!(pq_setting("DEFAULT", OCT_2026 + 86_400).0, Status::Unknown);
        assert_eq!(pq_setting("ENABLED", 0).0, Status::Pq);
        assert_eq!(pq_setting("DEFERRED", NOW).0, Status::NotPq);
        assert_eq!(pq_setting("DEFERRED", NOV_2027).0, Status::Pq);
        assert_eq!(pq_setting("LATER", NOW).0, Status::Unknown);
    }

    #[test]
    fn proxies_and_certificates() {
        let a = analyse(&data(), NOW);
        let rows: Vec<(&str, Status)> = a
            .rows
            .iter()
            .map(|f| (f.layer.as_str(), f.status))
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    "HTTPS proxy api-proxy (europe-west1) TLS policy",
                    Status::Pq
                ),
                ("SSL proxy mqtt-proxy TLS policy", Status::NotPq),
                ("HTTPS proxy shop-proxy TLS policy", Status::Pq),
                ("Compute SSL certificate shop.example.com", Status::Info),
                (
                    "Certificate Manager certificate api.example.com",
                    Status::Info
                ),
                ("Cloud Storage bucket shop-assets", Status::Pq),
                ("Cloud Storage bucket shop-cmek", Status::Pq),
                ("Compute Engine disk shop-cmek", Status::Pq),
                ("Compute Engine disk shop-data", Status::Pq),
                ("Cloud KMS key data-key", Status::Pq),
                ("Cloud KMS key pq-key", Status::Pq),
                ("Cloud KMS key signing-key", Status::NotPq),
                ("Cloud SQL instance shop-sql", Status::Pq),
                ("Cloud SQL instance shop-sql-gmek", Status::Pq),
                ("BigQuery dataset shop_analytics", Status::Pq),
                ("BigQuery dataset shop_cmek", Status::Pq),
                ("Cloud Spanner instance shop-spanner", Status::Pq),
                ("Cloud Spanner instance shop-spanner-cmek", Status::Pq),
                ("Filestore instance shop-filestore", Status::Pq),
                ("Filestore instance shop-filestore-cmek", Status::Pq),
                ("Bigtable instance shop-bigtable", Status::Pq),
                ("Bigtable instance shop-bigtable-cmek", Status::Pq),
                ("Firestore database (default)", Status::Pq),
                ("Firestore database shop-cmek", Status::Pq),
                ("Compute Engine snapshot shop-cmek", Status::Pq),
                ("Compute Engine snapshot shop-plain", Status::Pq),
                ("AlloyDB cluster shop-alloydb", Status::Pq),
                ("AlloyDB cluster shop-alloydb-cmek", Status::Pq),
            ]
        );
        assert!(a.rows[0].detail.starts_with("SSL policy pq-strict in europe-west1 (RESTRICTED, TLS 1.2 minimum): post-quantum key exchange ENABLED"), "{}", a.rows[0].detail);
        assert!(a.rows[1].detail.contains("DEFERRED") && a.rows[1].inferred());
        assert!(
            a.rows[2].detail.starts_with("no SSL policy"),
            "{}",
            a.rows[2].detail
        );
        assert!(a.rows[2]
            .detail
            .contains("34.120.10.20:443 EXTERNAL_MANAGED"));
        assert_eq!(a.account.as_deref(), Some("shop-prod-4821"));
        assert!(a.names.contains("shop-prod-4821") && a.names.contains("shop-proxy"));
        // The PEM gave the key; the managed certificate without one is unknown.
        assert!(
            a.rows[3].detail.starts_with("EC P-256"),
            "{}",
            a.rows[3].detail
        );
        assert!(
            a.rows[4].detail.starts_with("unknown key"),
            "{}",
            a.rows[4].detail
        );
        assert!(a.rows[5].detail.contains("Google-managed keys"));
        assert!(a.rows[6].detail.contains("CMEK") && a.rows[6].detail.contains("bucket-key"));
        assert!(a.rows[7].detail.contains("CMEK") && a.rows[7].detail.contains("disk-key"));
        assert!(a.rows[8].detail.contains("Google-managed keys"));
        assert!(a.names.contains("shop-assets") && a.names.contains("shop-cmek"));
        assert!(a.rows[9].detail.contains("GOOGLE_SYMMETRIC_ENCRYPTION"));
        assert!(a.rows[10].detail.contains("PQ_SIGN_ML_DSA_65"));
        assert!(a.rows[11].detail.contains("RSA_SIGN_PKCS1_2048_SHA256"));
        assert!(a.rows[12].detail.contains("CMEK") && a.rows[12].detail.contains("sql-key"));
        assert!(a.rows[13].detail.contains("Google-managed keys"));
        assert_eq!(
            gcp_kms_algorithm("GOOGLE_SYMMETRIC_ENCRYPTION").0,
            Status::Pq
        );
        assert_eq!(
            gcp_kms_algorithm("RSA_SIGN_PKCS1_2048_SHA256").0,
            Status::NotPq
        );
        assert_eq!(gcp_kms_algorithm("EC_SIGN_P256_SHA256").0, Status::NotPq);
        assert_eq!(gcp_kms_algorithm("UNKNOWN_ALGORITHM").0, Status::Info);
        assert_eq!(gcp_kms_algorithm("PQ_SIGN_ML_DSA_65").0, Status::Pq);
        assert_eq!(gcp_kms_algorithm("AES_128_GCM").0, Status::Partial);
        assert_eq!(gcp_kms_algorithm("").0, Status::Info);
        let targets: Vec<String> = a
            .targets
            .iter()
            .map(|t| format!("{}:{}", t.host, t.port))
            .collect();
        // External rules only; the internal one isn't reachable from here.
        assert_eq!(targets, ["34.111.5.6:8883", "34.120.10.20:443"]);
    }

    #[test]
    fn fetch_kms_enumerates_locations_keyrings_and_keys() {
        let calls = std::cell::RefCell::new(Vec::<String>::new());
        let run = |args: &[&str]| -> Result<Value> {
            calls.borrow_mut().push(args.join(" "));
            match (args.get(1), args.get(2)) {
                (Some(&"locations"), _) => Ok(json!([
                    {"name": "projects/p-1/locations/europe-west1", "locationId": "europe-west1"},
                    {"name": "projects/p-1/locations/global"}
                ])),
                (Some(&"keyrings"), _) => {
                    if args.contains(&"--location=global") {
                        Ok(json!([]))
                    } else {
                        Ok(json!([
                            {"name": "projects/p-1/locations/europe-west1/keyRings/shop"}
                        ]))
                    }
                }
                (Some(&"keys"), _) => Ok(json!([
                    {
                        "name": "projects/p-1/locations/europe-west1/keyRings/shop/cryptoKeys/data-key",
                        "purpose": "ENCRYPT_DECRYPT",
                        "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}
                    },
                    {
                        "name": "projects/p-1/locations/europe-west1/keyRings/shop/cryptoKeys/sign-key",
                        "purpose": "ASYMMETRIC_SIGN",
                        "versionTemplate": {"algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}
                    }
                ])),
                _ => Err(anyhow::anyhow!("unexpected call")),
            }
        };
        let mut d = Data::default();
        fetch_kms(&mut d, "p-1", &run);
        assert_eq!(d.kms_keys.len(), 2, "{:?}", d.notes);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        let calls = calls.into_inner();
        assert_eq!(calls[0], "kms locations list --project=p-1 --format=json");
        assert!(calls
            .iter()
            .any(|c| c == "kms keyrings list --location=europe-west1 --project=p-1 --format=json"));
        assert!(calls.iter().any(|c| c
            == "kms keys list --location=europe-west1 --keyring=shop --project=p-1 --format=json"));
        assert!(!calls
            .iter()
            .any(|c| c.contains("kms keys") && c.contains("--location=global")));
        let a = analyse(&d, NOV_2026);
        let kms: Vec<_> = a
            .rows
            .iter()
            .filter(|f| f.check == "gcp-kms-key")
            .map(|f| (f.layer.clone(), f.status))
            .collect();
        assert_eq!(
            kms,
            [
                ("Cloud KMS key data-key".to_string(), Status::Pq),
                ("Cloud KMS key sign-key".to_string(), Status::NotPq)
            ]
        );
    }

    #[test]
    fn fetch_kms_records_failures_as_notes() {
        let run = |_args: &[&str]| -> Result<Value> { Err(anyhow::anyhow!("PERMISSION_DENIED")) };
        let mut d = Data::default();
        fetch_kms(&mut d, "p-1", &run);
        assert!(d.kms_keys.is_empty());
        assert!(d
            .notes
            .iter()
            .any(|n| n.contains("gcloud kms locations list failed")));
    }

    #[test]
    fn remedies() {
        let a = analyse(&data(), NOW);
        let r = remedy(&a.rows[1]).unwrap();
        assert_eq!(
            r.steps[0].code.as_deref(),
            Some("gcloud compute ssl-policies update legacy-compat --global --post-quantum-key-exchange=ENABLED")
        );
        assert!(remedy(&a.rows[0]).is_none());
        // Before October 2026, no policy: create one and attach it.
        let early = analyse(&data(), OCT_2026 - 1);
        let r = remedy(&early.rows[2]).unwrap();
        assert!(r.steps[1]
            .code
            .as_deref()
            .unwrap()
            .contains("target-https-proxies update shop-proxy --global --ssl-policy pq-modern"));
    }

    #[test]
    fn input_is_recognised() {
        let mut d = Data::default();
        d.ingest(&json!([])).unwrap();
        d.ingest(&json!({"core": {"project": "p-1"}})).unwrap();
        assert_eq!(d.project.as_deref(), Some("p-1"));
        assert!(d.ingest(&json!({"items": []})).is_err());
        assert!(d.ingest(&json!([{"name": "x"}])).is_err());
        d.ingest(&json!([{"kind": "compute#urlMap", "name": "m"}]))
            .unwrap();
        d.ingest(&json!([{"kind": "storage#bucket", "name": "b"}]))
            .unwrap();
        assert_eq!(d.buckets.len(), 1);
        d.ingest(&json!([{"kind": "compute#disk", "name": "d"}]))
            .unwrap();
        assert_eq!(d.disks.len(), 1);
        d.ingest(&json!([{"kind": "bigquery#dataset", "datasetReference": {"datasetId": "x", "projectId": "p-1"}}]))
            .unwrap();
        assert_eq!(d.datasets.len(), 1);
        d.ingest(&json!([{"name": "projects/p-1/instances/sp", "config": "projects/p-1/instanceConfigs/regional-x"}]))
            .unwrap();
        assert_eq!(d.spanner_instances.len(), 1);
        d.ingest(&json!([{"name": "projects/p-1/databases/(default)", "locationId": "nam5"}]))
            .unwrap();
        assert_eq!(d.firestore_databases.len(), 1);
        d.ingest(&json!([{"kind": "compute#snapshot", "name": "s", "selfLink": "https://www.googleapis.com/compute/v1/projects/p-1/global/snapshots/s"}]))
            .unwrap();
        assert_eq!(d.snapshots.len(), 1);
        d.ingest(&json!([{"name": "projects/p-1/locations/europe-west1/clusters/c", "databaseVersion": "POSTGRES_16"}]))
            .unwrap();
        assert_eq!(d.alloydb_clusters.len(), 1);
    }
}
