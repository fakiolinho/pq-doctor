//! `pq-doctor cloud azure`: Application Gateway, Front Door (Standard and
//! Premium) and App Service, Key Vault certificates for the CBOM, and
//! Key Vault key / Storage account / managed disk / Azure SQL TDE / Cosmos DB /
//! PostgreSQL and MySQL flexible-server / Container Registry encryption
//! inventory (inferred from metadata; private key material and secrets are
//! never read).
//!
//! Verdicts, from Microsoft's own documentation (no connection):
//! - Front Door: a TLS key exchange policy per domain. `Standard` (the
//!   default, and always on default `*.azurefd.net` domains) offers
//!   SecP256r1MLKEM768 and X25519MLKEM768; `Enhanced` SecP256r1MLKEM768;
//!   `Custom` the groups chosen (`serverTlsGroups`).
//!   https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy
//! - App Service (and Functions on App Service): X25519MLKEM768 on TLS 1.3
//!   at the front end in public Azure, platform-managed, no setting. Not
//!   Functions on Container Apps; App Service Environments aren't named.
//!   https://learn.microsoft.com/en-us/azure/app-service/overview-tls
//! - Application Gateway: Microsoft documents no post-quantum key exchange
//!   for its TLS policies, and hybrid ML-KEM needs TLS 1.3, which only v2
//!   SKUs with the 2022 or CustomV2 policies offer. TLS 1.2 at most: not PQ;
//!   TLS 1.3: unknown.
//!   https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview

use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::Value;

use super::{last, parse_time, s, Analysis, CloudCert};
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Status};
use crate::target::{Kind, Target};
use crate::tls::StartTls;

fn step(text: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: None,
    }
}

/// The az CLI's JSON (`-o json`), gathered from files or calls.
#[derive(Debug, Default)]
pub struct Data {
    /// `az network application-gateway list`.
    pub app_gateways: Vec<Value>,
    /// `az afd profile list`.
    pub afd_profiles: Vec<Value>,
    /// `az afd custom-domain list`.
    pub afd_domains: Vec<Value>,
    /// `az afd endpoint list`.
    pub afd_endpoints: Vec<Value>,
    /// `az webapp list` (and `az functionapp list`).
    pub sites: Vec<Value>,
    /// `az keyvault certificate show` (or `list`), by certificate URL
    /// without its version.
    pub kv_certs: BTreeMap<String, Value>,
    /// `az keyvault key show` (or list items with `kid`/`attributes`).
    pub kv_keys: Vec<Value>,
    /// `az storage account list`.
    pub storage_accounts: Vec<Value>,
    /// `az disk list`.
    pub disks: Vec<Value>,
    /// `az sql db tde show` (Transparent Data Encryption status per database).
    pub sql_tde: Vec<Value>,
    /// `az cosmosdb list` (account encryption metadata).
    pub cosmos_accounts: Vec<Value>,
    /// `az postgres flexible-server list`.
    pub postgres_servers: Vec<Value>,
    /// `az mysql flexible-server list`.
    pub mysql_servers: Vec<Value>,
    /// `az acr list`.
    pub container_registries: Vec<Value>,
    /// `az redis list`.
    pub redis_caches: Vec<Value>,
    /// `az servicebus namespace list`.
    pub servicebus_namespaces: Vec<Value>,
    /// `az account show` → `id`, or the resource ids' subscription.
    pub subscription: Option<String>,
    /// `az account show` → `environmentName` (`AzureCloud` is public Azure).
    pub environment: Option<String>,
    /// Calls that failed.
    pub notes: Vec<String>,
}

/// A property, at the top level (az flattens most) or under `properties`.
fn prop<'a>(v: &'a Value, key: &str) -> &'a Value {
    match v.get(key) {
        Some(x) if !x.is_null() => x,
        _ => v
            .get("properties")
            .and_then(|p| p.get(key))
            .unwrap_or(&Value::Null),
    }
}

fn ps<'a>(v: &'a Value, key: &str) -> &'a str {
    prop(v, key).as_str().unwrap_or("")
}

/// The `segment` part of an Azure resource id (`resourceGroups`, `profiles`).
fn id_part<'a>(id: &'a str, segment: &str) -> Option<&'a str> {
    let mut it = id.split('/');
    while let Some(p) = it.next() {
        if p.eq_ignore_ascii_case(segment) {
            return it.next().filter(|x| !x.is_empty());
        }
    }
    None
}

/// A Key Vault certificate's URL without its version.
fn kv_key(id: &str) -> Option<String> {
    let (base, rest) = id.split_once("/certificates/")?;
    let name = rest.split('/').next()?;
    Some(format!("{base}/certificates/{name}"))
}

impl Data {
    /// Add one output: a list of resources (by `type`), Key Vault
    /// certificates, or `az account show`.
    pub fn ingest(&mut self, v: &Value) -> Result<()> {
        if v.is_object() {
            if v.get("tenantId").is_some() && v.get("type").is_none() && v.get("id").is_some() {
                self.subscription = Some(s(v, "id").to_string());
                self.environment = v
                    .get("environmentName")
                    .and_then(Value::as_str)
                    .map(String::from);
                return Ok(());
            }
            return self.item(v);
        }
        let Some(items) = v.as_array() else {
            anyhow::bail!("not az CLI JSON pq-doctor reads");
        };
        for it in items {
            self.item(it)?;
        }
        Ok(())
    }

    fn item(&mut self, it: &Value) -> Result<()> {
        let id = s(it, "id");
        if let Some(k) = kv_key(id).filter(|_| id.contains(".vault")) {
            // `show` has the key's details; `list` doesn't: keep the richer one.
            let richer = it.get("policy").is_some() || !self.kv_certs.contains_key(&k);
            if richer {
                self.kv_certs.insert(k, it.clone());
            }
            return Ok(());
        }
        // Key Vault keys (`az keyvault key show` has a `key` object with
        // kid/kty; a list item has kid/attributes). No private material.
        if it.pointer("/key/kid").is_some()
            || it.pointer("/key/kty").is_some()
            || (it.get("kid").is_some() && it.get("attributes").is_some())
        {
            self.kv_keys.push(it.clone());
            return Ok(());
        }
        let ty = s(it, "type").to_ascii_lowercase();
        if it.get("type").is_none()
            && it.get("databaseName").is_some()
            && it.get("status").is_some()
        {
            if self.subscription.is_none() {
                self.subscription = id_part(id, "subscriptions").map(String::from);
            }
            self.sql_tde.push(it.clone());
            return Ok(());
        }
        let into = match ty.as_str() {
            "microsoft.network/applicationgateways" => &mut self.app_gateways,
            "microsoft.cdn/profiles" => &mut self.afd_profiles,
            "microsoft.cdn/profiles/customdomains" => &mut self.afd_domains,
            "microsoft.cdn/profiles/afdendpoints" => &mut self.afd_endpoints,
            "microsoft.web/sites" => &mut self.sites,
            "microsoft.storage/storageaccounts" => &mut self.storage_accounts,
            "microsoft.compute/disks" => &mut self.disks,
            "microsoft.sql/servers/databases/transparentdataencryption" => &mut self.sql_tde,
            "microsoft.documentdb/databaseaccounts" => &mut self.cosmos_accounts,
            "microsoft.dbforpostgresql/flexibleservers" => &mut self.postgres_servers,
            "microsoft.dbformysql/flexibleservers" => &mut self.mysql_servers,
            "microsoft.containerregistry/registries" => &mut self.container_registries,
            "microsoft.cache/redis" => &mut self.redis_caches,
            "microsoft.servicebus/namespaces" => &mut self.servicebus_namespaces,
            // Vaults (`az keyvault list`) and other resources: nothing to judge.
            t if t.starts_with("microsoft.") => return Ok(()),
            _ => anyhow::bail!("not az CLI JSON pq-doctor reads: expected `az network application-gateway list`, `az afd profile list`, `az afd endpoint list`, `az afd custom-domain list`, `az webapp list`, `az storage account list`, `az disk list`, `az sql db tde show`, `az cosmosdb list`, `az postgres flexible-server list`, `az mysql flexible-server list`, `az acr list`, `az redis list`, `az servicebus namespace list`, `az keyvault certificate show`, `az keyvault key show` or `az account show` output"),
        };
        into.push(it.clone());
        if self.subscription.is_none() {
            self.subscription = id_part(id, "subscriptions").map(String::from);
        }
        Ok(())
    }
}

/// Is an Application Gateway TLS policy able to offer TLS 1.3? With its
/// description. `None` policy: the gateway's default.
fn appgw_policy(policy: &Value, default: &str) -> (String, bool) {
    let ty = s(policy, "policyType");
    let name = s(policy, "policyName");
    match (ty, name) {
        ("CustomV2", _) => (
            format!(
                "CustomV2 (minimum {})",
                match s(policy, "minProtocolVersion") {
                    "" => "TLSv1_2",
                    m => m,
                }
            ),
            true,
        ),
        ("Custom", _) => ("Custom (v1 custom policies stop at TLS 1.2)".into(), false),
        (_, "") => {
            let d = if default.is_empty() {
                "AppGwSslPolicy20150501"
            } else {
                default
            };
            (
                format!("default {d}"),
                d.starts_with("AppGwSslPolicy20220101"),
            )
        }
        (_, n) => (n.to_string(), n.starts_with("AppGwSslPolicy20220101")),
    }
}

const AFD_STANDARD: &str = "SecP256r1MLKEM768 and X25519MLKEM768";

/// Grade a Key Vault key type (`kty`) for key-custody/PQ readiness.
fn key_vault_key_assessment(kty: &str) -> (Status, &'static str) {
    let u = kty.to_ascii_uppercase();
    if u.contains("ML-DSA")
        || u.contains("ML_DSA")
        || u.contains("MLDSA")
        || u.contains("ML-KEM")
        || u.contains("ML_KEM")
        || u.contains("SLH")
    {
        (
            Status::Pq,
            "post-quantum key type; verify its use and custody",
        )
    } else if u.starts_with("RSA") || u.starts_with("EC") {
        (
            Status::NotPq,
            "classical RSA/EC asymmetric key; migrate signing to ML-DSA and key establishment/wrapping to ML-KEM where supported, or use symmetric AES-256 for encryption at rest",
        )
    } else if u == "OCT" || u == "OCT-HSM" {
        (
            Status::Info,
            "symmetric key type; verify the key uses 256-bit AES and check custody/rotation",
        )
    } else if kty.is_empty() {
        (
            Status::Info,
            "key type is missing from the input; verify the Key Vault key type",
        )
    } else {
        (
            Status::Info,
            "key type is not classified; verify its algorithm and quantum readiness",
        )
    }
}

/// Judge everything; list the Key Vault certificates.
pub fn analyse(d: &Data, now: i64) -> Analysis {
    let mut a = Analysis::default();
    a.notes.extend(d.notes.iter().cloned());

    for gw in &d.app_gateways {
        let name = s(gw, "name");
        let rg = id_part(s(gw, "id"), "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        a.names.insert(rg.to_string());
        let https = prop(gw, "httpListeners").as_array().is_some_and(|l| {
            l.iter()
                .any(|x| ps(x, "protocol").eq_ignore_ascii_case("https"))
        });
        if !https {
            a.notes.push(format!(
                "Application Gateway {name} has no HTTPS listener (not judged)."
            ));
            continue;
        }
        let sku = prop(gw, "sku");
        let tier = s(sku, "tier");
        let v2 = tier.ends_with("_v2");
        let default = ps(gw, "defaultPredefinedSslPolicy");
        let mut policies = vec![(String::new(), prop(gw, "sslPolicy").clone())];
        if let Some(profiles) = prop(gw, "sslProfiles").as_array() {
            for p in profiles {
                policies.push((s(p, "name").to_string(), prop(p, "sslPolicy").clone()));
            }
        }
        for (profile, pol) in policies {
            let (desc, tls13) = appgw_policy(&pol, default);
            let at = format!("{tier}, resource group {rg}");
            let (status, detail) = if !v2 {
                (Status::NotPq, format!("TLS policy {desc} ({at}): v1 SKUs stop at TLS 1.2, and hybrid ML-KEM needs TLS 1.3 (inferred)"))
            } else if !tls13 {
                (Status::NotPq, format!("TLS policy {desc} ({at}): TLS 1.2 at most, and hybrid ML-KEM needs TLS 1.3 (inferred)"))
            } else {
                (Status::Unknown, format!("TLS policy {desc} ({at}): offers TLS 1.3, but Microsoft documents no post-quantum key exchange for Application Gateway; `pq-doctor probe` a listener to see what it negotiates"))
            };
            let layer = if profile.is_empty() {
                format!("Application Gateway {name} TLS policy")
            } else {
                a.names.insert(profile.clone());
                format!("Application Gateway {name} SSL profile {profile}")
            };
            a.rows
                .push(Finding::new(layer, status, detail).with_check("azure-appgw-policy"));
        }
    }

    for p in &d.afd_profiles {
        a.names.insert(s(p, "name").to_string());
        let sku = s(prop(p, "sku"), "name");
        if !sku.ends_with("_AzureFrontDoor") && !sku.is_empty() {
            // Classic CDN profiles (Standard_Microsoft, ...): not Front Door.
            a.notes.push(format!(
                "CDN profile {} ({sku}) is not Front Door Standard/Premium: not judged.",
                s(p, "name")
            ));
        }
    }
    let mut eps: Vec<&Value> = d.afd_endpoints.iter().collect();
    eps.sort_by_key(|e| ps(e, "hostName").to_string());
    for e in eps {
        let host = ps(e, "hostName");
        let profile = id_part(s(e, "id"), "profiles").unwrap_or("");
        a.rows.push(
            Finding::new(
                format!("Front Door endpoint {host}"),
                Status::Pq,
                format!("default domain of profile {profile}: always the Standard key exchange policy, {AFD_STANDARD} on TLS 1.3 (TLS 1.2 clients get a classical group) (inferred)"),
            )
            .with_check("azure-afd-tls"),
        );
        if !host.is_empty() {
            let mut t = Target::new(Kind::Tls(StartTls::None), host, 443);
            t.label = Some(format!("Front Door {profile}"));
            a.targets.push(t);
        }
    }
    let mut doms: Vec<&Value> = d.afd_domains.iter().collect();
    doms.sort_by_key(|x| ps(x, "hostName").to_string());
    for dom in doms {
        let host = ps(dom, "hostName");
        let profile = id_part(s(dom, "id"), "profiles").unwrap_or("");
        let tls = prop(dom, "tlsSettings");
        let policy = match s(tls, "serverTlsGroupPolicy") {
            "" => "Standard",
            p => p,
        };
        let groups: Vec<&str> = tls
            .get("serverTlsGroups")
            .and_then(Value::as_array)
            .map(|g| g.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let minimum = match s(tls, "minimumTlsVersion") {
            "" => String::new(),
            m => format!(", minimum {m}"),
        };
        let at = format!("profile {profile}{minimum}");
        let (status, detail) = match policy {
            "Standard" => (Status::Pq, format!("key exchange policy Standard ({at}): {AFD_STANDARD} on TLS 1.3 (inferred)")),
            "Enhanced" => (Status::Pq, format!("key exchange policy Enhanced ({at}): SecP256r1MLKEM768 on TLS 1.3, no X25519-based groups (inferred)")),
            "Custom" => {
                let hybrid: Vec<&str> = groups.iter().copied().filter(|g| g.contains("MLKEM")).collect();
                if hybrid.is_empty() {
                    (Status::NotPq, format!("key exchange policy Custom ({at}): only classical groups ({}) (inferred)", groups.join(", ")))
                } else {
                    (Status::Pq, format!("key exchange policy Custom ({at}): {} on TLS 1.3 (inferred)", hybrid.join(", ")))
                }
            }
            other => (Status::Unknown, format!("key exchange policy {other} ({at}): a policy pq-doctor doesn't know")),
        };
        a.rows.push(
            Finding::new(format!("Front Door domain {host}"), status, detail)
                .with_check("azure-afd-tls"),
        );
        if !host.is_empty() {
            let mut t = Target::new(Kind::Tls(StartTls::None), host, 443);
            t.label = Some(format!("Front Door {profile}"));
            a.targets.push(t);
        }
    }

    let public = d
        .environment
        .as_deref()
        .is_none_or(|e| e.eq_ignore_ascii_case("AzureCloud"));
    let mut sites: Vec<&Value> = d.sites.iter().collect();
    sites.sort_by_key(|x| s(x, "name").to_string());
    for site in sites {
        let name = s(site, "name");
        let rg = id_part(s(site, "id"), "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        a.names.insert(rg.to_string());
        let kind = s(site, "kind");
        let min = ps(prop(site, "siteConfig"), "minTlsVersion");
        let https_only = prop(site, "httpsOnly").as_bool();
        let mut at = format!("resource group {rg}");
        if !min.is_empty() {
            at.push_str(&format!(", minimum TLS {min}"));
        }
        let what = if kind.contains("functionapp") {
            "Function app"
        } else {
            "App Service"
        };
        let (status, mut detail) = if kind.contains("azurecontainerapps") {
            (Status::Unknown, format!("{what} on Azure Container Apps ({at}): not covered by App Service's post-quantum support, and Microsoft doesn't document it for Container Apps"))
        } else if !prop(site, "hostingEnvironmentProfile").is_null() {
            (Status::Unknown, format!("{what} in an App Service Environment ({at}): Microsoft's post-quantum documentation doesn't name App Service Environments"))
        } else if !public {
            (Status::Unknown, format!("{what} in {} ({at}): App Service's post-quantum support is documented for public Azure", d.environment.as_deref().unwrap_or("")))
        } else {
            (Status::Pq, format!("{what} ({at}): X25519MLKEM768 on TLS 1.3 at the App Service front end, platform-managed, no setting (inferred)"))
        };
        let status = if status == Status::Pq && https_only == Some(false) {
            detail = detail.replace(
                " (inferred)",
                "; but it also serves plain HTTP (httpsOnly false) (inferred)",
            );
            Status::Partial
        } else {
            status
        };
        a.rows.push(
            Finding::new(format!("{what} {name}"), status, detail)
                .with_check("azure-appservice-tls"),
        );
        let mut hosts: Vec<&str> = prop(site, "hostNames")
            .as_array()
            .map(|h| h.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let default_host = ps(site, "defaultHostName");
        if !hosts.contains(&default_host) {
            hosts.push(default_host);
        }
        for h in hosts.into_iter().filter(|h| !h.is_empty()) {
            let mut t = Target::new(Kind::Tls(StartTls::None), h, 443);
            t.label = Some(format!("{what} {name}"));
            a.targets.push(t);
        }
    }

    for (url, c) in &d.kv_certs {
        let name = last(url);
        a.names.insert(name.to_string());
        if let Some(vault) = url
            .strip_prefix("https://")
            .and_then(|h| h.split('.').next())
        {
            a.names.insert(vault.to_string());
        }
        let keyp = c.pointer("/policy/keyProperties").unwrap_or(&Value::Null);
        let x509 = c
            .pointer("/policy/x509CertificateProperties")
            .unwrap_or(&Value::Null);
        let sans: Vec<String> = x509
            .pointer("/subjectAlternativeNames/dnsNames")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let cn = s(x509, "subject")
            .split(',')
            .find_map(|p| p.trim().strip_prefix("CN="))
            .unwrap_or("");
        let domain = if !cn.is_empty() {
            cn.to_string()
        } else {
            sans.first().cloned().unwrap_or_else(|| name.to_string())
        };
        let kt = s(keyp, "keyType");
        let alg = if kt.starts_with("RSA") {
            "RSA"
        } else if kt.starts_with("EC") {
            "EC"
        } else {
            ""
        };
        let attrs = c.get("attributes").unwrap_or(&Value::Null);
        let cert = CloudCert {
            provider: "azure-key-vault".into(),
            id: url.clone(),
            sans: sans.into_iter().filter(|n| *n != domain).collect(),
            domain,
            key_algorithm: alg.into(),
            key_size: keyp
                .get("keySize")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok()),
            curve: keyp
                .get("curve")
                .and_then(Value::as_str)
                .map(|c| c.trim_end_matches('K').to_string()),
            not_before_unix: attrs.get("notBefore").and_then(parse_time),
            not_after_unix: attrs.get("expires").and_then(parse_time),
            issuer: c
                .pointer("/policy/issuerParameters/name")
                .and_then(Value::as_str)
                .map(String::from),
            sha256: None,
            state: attrs
                .get("enabled")
                .and_then(Value::as_bool)
                .map(|e| if e { "enabled" } else { "disabled" }.to_string()),
            in_use: None,
        };
        a.rows.push(cert.finding("Key Vault", now));
    }

    let mut keys: Vec<&Value> = d.kv_keys.iter().collect();
    keys.sort_by_key(|item| {
        let obj = item.get("key").unwrap_or(item);
        let kid = match (s(obj, "kid"), s(item, "kid")) {
            ("", b) => b,
            (a, _) => a,
        };
        kid.to_string()
    });
    for item in keys {
        let obj = item.get("key").unwrap_or(item);
        let kid = match (s(obj, "kid"), s(item, "kid")) {
            ("", b) => b,
            (a, _) => a,
        };
        let name = if kid.is_empty() {
            "<unnamed>".to_string()
        } else {
            last(kid).to_string()
        };
        a.names.insert(name.clone());
        if let Some(vault) = kid
            .strip_prefix("https://")
            .and_then(|h| h.split('.').next())
        {
            a.names.insert(vault.to_string());
        }
        let kty = match (s(obj, "kty"), s(item, "kty")) {
            ("", b) => b,
            (a, _) => a,
        };
        let ops: Vec<&str> = obj
            .get("key_ops")
            .or_else(|| item.get("key_ops"))
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let attrs = item.get("attributes").cloned().unwrap_or_default();
        let enabled = attrs.get("enabled").and_then(Value::as_bool);
        let exp = attrs.get("exp").and_then(parse_time);
        let (status, verdict) = key_vault_key_assessment(kty);
        let mut parts = vec![format!(
            "kty {}",
            if kty.is_empty() { "missing" } else { kty }
        )];
        if !ops.is_empty() {
            parts.push(format!("ops {}", ops.join(", ")));
        }
        if let Some(e) = enabled {
            parts.push(if e {
                "enabled".into()
            } else {
                "disabled".into()
            });
        }
        if let Some(t) = exp {
            let days = (t - now).div_euclid(86_400);
            parts.push(if days < 0 {
                format!(
                    "expired {}",
                    crate::cert::rfc3339(t).get(..10).unwrap_or("")
                )
            } else {
                format!(
                    "expires {} ({days} days)",
                    crate::cert::rfc3339(t).get(..10).unwrap_or("")
                )
            });
        }
        if let Some(rp) = item.get("rotationPolicy") {
            let enabled = rp.pointer("/attributes/enabled").and_then(Value::as_bool);
            let has_actions = rp
                .get("lifetimeActions")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            parts.push(if enabled == Some(false) {
                "rotation policy disabled".into()
            } else if has_actions {
                "rotation policy configured".into()
            } else {
                "rotation policy present without lifetime actions".into()
            });
        }
        let detail = format!(
            "Key Vault key {name}: {}: {verdict} (inferred from Key Vault metadata; private key material is never read, and rotation/custody are only as reported)",
            parts.join(", ")
        );
        a.rows.push(
            Finding::new(format!("Key Vault key {name}"), status, detail)
                .with_check("azure-keyvault-key"),
        );
    }

    let mut accounts: Vec<&Value> = d.storage_accounts.iter().collect();
    accounts.sort_by_key(|x| s(x, "name").to_string());
    for acct in accounts {
        let name = s(acct, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(acct, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let enc = prop(acct, "encryption");
        let key_source = s(enc, "keySource");
        let services = enc.get("services").and_then(Value::as_object);
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let (status, detail) = if let Some(svcs) = services {
            let mut enabled = Vec::new();
            let mut disabled = Vec::new();
            let mut key_types: Vec<String> = Vec::new();
            for (svc, val) in svcs {
                let e = val.get("enabled").and_then(Value::as_bool);
                let kt = s(val, "keyType");
                if !kt.is_empty() && !key_types.iter().any(|x| x == kt) {
                    key_types.push(kt.to_string());
                }
                if e == Some(false) {
                    disabled.push(svc.clone());
                } else if e == Some(true) {
                    enabled.push(svc.clone());
                }
            }
            if !disabled.is_empty() {
                (
                    Status::NotPq,
                    format!("Storage account {name}{where_rg}: encryption is disabled for {}; enable AES-256 encryption for every storage service and verify key custody (inferred)", disabled.join(", ")),
                )
            } else if enabled.is_empty() && key_types.is_empty() {
                (
                    Status::Info,
                    format!("Storage account {name}{where_rg}: encryption services have no enabled flag in the input; verify encryption/key source (inferred)"),
                )
            } else {
                let all = if enabled.is_empty() {
                    "configured services".to_string()
                } else {
                    enabled.join(", ")
                };
                let kt = if key_types.is_empty() {
                    "unknown".to_string()
                } else {
                    key_types.join(", ")
                };
                let cmk = key_source.to_ascii_lowercase().contains("keyvault")
                    || key_types
                        .iter()
                        .any(|k| k.to_ascii_lowercase().contains("keyvault"));
                if cmk {
                    (
                        Status::Info,
                        format!("Storage account {name}{where_rg}: encryption enabled for {all} with key source {} / key type {kt} (customer-managed Key Vault key); Azure Storage encrypts data with AES-256, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation (inferred)", if key_source.is_empty() { "<missing>" } else { key_source }),
                    )
                } else {
                    (
                        Status::Pq,
                        format!("Storage account {name}{where_rg}: encryption enabled for {all} with platform-managed Microsoft.Storage keys (AES-256); verify key custody/rotation and any customer-managed migration (inferred)"),
                    )
                }
            }
        } else {
            (
                Status::Info,
                format!("Storage account {name}{where_rg}: encryption services are missing from the input; Azure Storage encrypts data at rest with AES-256 by default, verify key source/custody (inferred)"),
            )
        };
        a.rows.push(
            Finding::new(format!("Storage account {name} encryption"), status, detail)
                .with_check("azure-storage-encryption"),
        );
    }

    let mut disks: Vec<&Value> = d.disks.iter().collect();
    disks.sort_by_key(|x| s(x, "name").to_string());
    for disk in disks {
        let name = s(disk, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(disk, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let enc_type = s(prop(disk, "encryption"), "type");
        let ade_enabled = prop(disk, "encryptionSettingsCollection")
            .get("enabled")
            .and_then(Value::as_bool);
        let (status, detail) = if enc_type.is_empty() {
            if ade_enabled == Some(true) {
                (
                    Status::Info,
                    format!("Managed disk {name}{where_rg}: Azure Disk Encryption (guest) is enabled; platform-managed encryption at rest is the default, verify key source/custody (inferred)"),
                )
            } else {
                (
                    Status::Info,
                    format!("Managed disk {name}{where_rg}: encryption metadata is missing from the input; Azure managed disks are encrypted at rest with platform-managed keys by default, verify key source/custody (inferred)"),
                )
            }
        } else if enc_type.to_ascii_lowercase().contains("customer") {
            (
                Status::Info,
                format!("Managed disk {name}{where_rg}: encryption type {enc_type} uses a customer-managed Key Vault key; disk data is AES-256 encrypted, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation (inferred)"),
            )
        } else {
            (
                Status::Pq,
                format!("Managed disk {name}{where_rg}: encryption type {enc_type} (platform-managed keys, AES-256); verify key custody/rotation and snapshots (inferred)"),
            )
        };
        a.rows.push(
            Finding::new(format!("Managed disk {name} encryption"), status, detail)
                .with_check("azure-disk-encryption"),
        );
    }

    let mut tde_rows: Vec<&Value> = d.sql_tde.iter().collect();
    tde_rows.sort_by_key(|x| {
        let id = s(x, "id");
        let server = match (s(x, "serverName"), id_part(id, "servers")) {
            ("", Some(v)) => v,
            (v, _) if !v.is_empty() => v,
            _ => "",
        };
        let db = match (s(x, "databaseName"), id_part(id, "databases")) {
            ("", Some(v)) => v,
            (v, _) if !v.is_empty() => v,
            _ => "",
        };
        (server.to_string(), db.to_string(), id.to_string())
    });
    for item in tde_rows {
        let id = s(item, "id");
        let server = match (s(item, "serverName"), id_part(id, "servers")) {
            ("", Some(v)) => v,
            (v, _) if !v.is_empty() => v,
            _ => "",
        };
        let db = match (s(item, "databaseName"), id_part(id, "databases")) {
            ("", Some(v)) => v,
            (v, _) if !v.is_empty() => v,
            _ => "",
        };
        if db.is_empty() {
            continue;
        }
        let rg = match (s(item, "resourceGroup"), id_part(id, "resourceGroups")) {
            ("", Some(v)) => v,
            (v, _) if !v.is_empty() => v,
            _ => "",
        };
        a.names.insert(db.to_string());
        if !server.is_empty() {
            a.names.insert(server.to_string());
        }
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_s = if server.is_empty() {
            String::new()
        } else {
            format!(" on server {server}")
        };
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let raw = ps(item, "status");
        let lower = raw.to_ascii_lowercase();
        let (status, detail) = match lower.as_str() {
            "enabled" => (
                Status::Pq,
                format!(
                    "SQL database {db}{where_s}{where_rg}: TDE status Enabled; Azure SQL Database encrypts data at rest with AES-256 via Transparent Data Encryption; the key protector (service-managed or customer-managed Key Vault key) is not reported by this TDE metadata call, verify key custody and rotation (inferred)"
                ),
            ),
            "disabled" => (
                Status::NotPq,
                format!(
                    "SQL database {db}{where_s}{where_rg}: TDE status Disabled; enable Transparent Data Encryption with AES-256 (service-managed key or customer-managed Key Vault key)"
                ),
            ),
            other => (
                Status::Info,
                format!(
                    "SQL database {db}{where_s}{where_rg}: TDE status {}; verify Transparent Data Encryption is enabled and check the key protector (inferred)",
                    if other.is_empty() {
                        "missing from the input".to_string()
                    } else {
                        raw.to_string()
                    }
                ),
            ),
        };
        let layer = if server.is_empty() {
            format!("SQL database {db} encryption")
        } else {
            format!("SQL database {server}/{db} encryption")
        };
        a.rows
            .push(Finding::new(layer, status, detail).with_check("azure-sql-encryption"));
    }

    let mut cosmos: Vec<&Value> = d.cosmos_accounts.iter().collect();
    cosmos.sort_by_key(|x| s(x, "name").to_string());
    for acct in cosmos {
        let name = s(acct, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(acct, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let mut cmk = ps(acct, "keyVaultKeyUri");
        if cmk.is_empty() {
            cmk = acct
                .pointer("/encryption/keyVaultKeyUri")
                .and_then(Value::as_str)
                .unwrap_or("");
        }
        let (status, detail) = if !cmk.is_empty() {
            a.names.insert(last(cmk).to_string());
            (
                Status::Info,
                format!(
                    "Cosmos DB account {name}{where_rg}: customer-managed key {} is configured; Cosmos DB encrypts data at rest with AES-256, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation (inferred)",
                    last(cmk)
                ),
            )
        } else {
            (
                Status::Pq,
                format!(
                    "Cosmos DB account {name}{where_rg}: Cosmos DB encrypts data at rest with AES-256 using Microsoft-managed keys by default; verify key custody/rotation and any customer-managed key migration (inferred)"
                ),
            )
        };
        a.rows.push(
            Finding::new(
                format!("Cosmos DB account {name} encryption"),
                status,
                detail,
            )
            .with_check("azure-cosmosdb-encryption"),
        );
    }

    let mut flex: Vec<(&str, &Value)> = Vec::new();
    for v in &d.postgres_servers {
        flex.push(("PostgreSQL", v));
    }
    for v in &d.mysql_servers {
        flex.push(("MySQL", v));
    }
    flex.sort_by_key(|(provider, x)| (s(x, "name").to_string(), provider.to_string()));
    for (provider, item) in flex {
        let name = s(item, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(item, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let de = prop(item, "dataEncryption");
        let de_type = s(de, "type");
        let key_uri = [
            "primaryKeyUri",
            "primaryKeyURI",
            "keyUri",
            "keyVaultKeyUri",
            "primary_key_uri",
        ]
        .iter()
        .find_map(|k| de.get(*k).and_then(Value::as_str))
        .unwrap_or("");
        let lower = de_type.to_ascii_lowercase();
        let (status, detail) = if !key_uri.is_empty()
            || lower.contains("keyvault")
            || lower.contains("customer")
        {
            if !key_uri.is_empty() {
                a.names.insert(last(key_uri).to_string());
            }
            (
                Status::Info,
                format!("{provider} flexible server {name}{where_rg}: customer-managed key {} is configured; Azure Database for {provider} Flexible Server encrypts data at rest with AES-256, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation (inferred)", if key_uri.is_empty() { "<missing URI>" } else { last(key_uri) }),
            )
        } else if de_type.is_empty()
            || lower.contains("systemmanaged")
            || lower.contains("service")
            || lower.contains("platform")
        {
            (
                Status::Pq,
                format!("{provider} flexible server {name}{where_rg}: Azure Database for {provider} Flexible Server encrypts data at rest with AES-256 using service-managed keys by default; verify backups, key custody and any customer-managed key migration (inferred)"),
            )
        } else {
            (
                Status::Info,
                format!("{provider} flexible server {name}{where_rg}: data encryption type {de_type} is not classified; verify encryption at rest and key custody (inferred)"),
            )
        };
        let (layer, check) = if provider == "PostgreSQL" {
            (
                format!("PostgreSQL flexible server {name} encryption"),
                "azure-postgres-encryption",
            )
        } else {
            (
                format!("MySQL flexible server {name} encryption"),
                "azure-mysql-encryption",
            )
        };
        a.rows
            .push(Finding::new(layer, status, detail).with_check(check));
    }

    let mut caches: Vec<&Value> = d.redis_caches.iter().collect();
    caches.sort_by_key(|x| s(x, "name").to_string());
    for cache in caches {
        let name = s(cache, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(cache, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let sku = prop(cache, "sku");
        let sku_name = s(sku, "name");
        let capacity = sku.get("capacity").and_then(Value::as_u64);
        let mut cmk = String::new();
        if let Some(rc) = prop(cache, "redisConfiguration").as_object() {
            for k in [
                "key-encryption-key",
                "keyEncryptionKey",
                "key-encryption-key-uri",
                "key_encryption_key",
                "encryption-key-identity",
                "encryptionKeyIdentity",
            ] {
                if let Some(v) = rc.get(k).and_then(Value::as_str).filter(|x| !x.is_empty()) {
                    cmk = v.to_string();
                    break;
                }
            }
        }
        if cmk.is_empty() {
            let enc = prop(cache, "encryption");
            cmk = ["keyVaultKeyUri", "keyIdentifier", "keyId", "keyUri"]
                .iter()
                .find_map(|k| {
                    enc.get(*k)
                        .and_then(Value::as_str)
                        .filter(|x| !x.is_empty())
                })
                .unwrap_or("")
                .to_string();
        }
        let sku_l = sku_name.to_ascii_lowercase();
        let no_disk_encryption =
            (sku_l == "basic" || sku_l == "standard") && capacity.is_some_and(|c| c <= 1);
        let (status, detail) = if !cmk.is_empty() {
            a.names.insert(last(&cmk).to_string());
            (
                Status::Info,
                format!(
                    "Redis cache {name}{where_rg}: customer-managed key {} is configured for disk encryption; Azure Cache for Redis encrypts disks with the customer-managed key wrapping Microsoft-managed keys, verify the Key Vault key (RSA), custody and rotation (inferred); data in memory is not service-encrypted",
                    last(&cmk)
                ),
            )
        } else if no_disk_encryption {
            (
                Status::NotPq,
                format!(
                    "Redis cache {name}{where_rg}: {} {} has no disk encryption (Basic/Standard C0/C1 do not support disk encryption); data in memory is not encrypted at rest by the service; move to a supported SKU/Azure Managed Redis or encrypt data in the application",
                    if sku_name.is_empty() { "<unknown>" } else { sku_name },
                    capacity.map(|c| format!("C{c}")).unwrap_or_default()
                ),
            )
        } else if sku_l.is_empty() {
            (
                Status::Info,
                format!(
                    "Redis cache {name}{where_rg}: SKU/encryption metadata is missing from the input; Azure Cache for Redis encrypts disks with Microsoft-managed keys by default on supported SKUs, verify disk encryption and key custody (inferred)"
                ),
            )
        } else {
            (
                Status::Pq,
                format!(
                    "Redis cache {name}{where_rg}: {sku_name} cache disks are encrypted at rest with Microsoft-managed keys by default (inferred); data in memory is not service-encrypted, verify key custody/rotation and application-level encryption where required"
                ),
            )
        };
        a.rows.push(
            Finding::new(format!("Redis cache {name} encryption"), status, detail)
                .with_check("azure-redis-encryption"),
        );
    }

    let mut buses: Vec<&Value> = d.servicebus_namespaces.iter().collect();
    buses.sort_by_key(|x| s(x, "name").to_string());
    for ns in buses {
        let name = s(ns, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(ns, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let sku = prop(ns, "sku");
        let sku_name = s(sku, "name");
        let tier = s(sku, "tier");
        let enc = prop(ns, "encryption");
        let key_source = s(enc, "keySource");
        let mut key_name = String::new();
        let mut key_uri = String::new();
        if let Some(items) = enc.get("keyVaultProperties").and_then(Value::as_array) {
            if let Some(first) = items.first() {
                key_name = s(first, "keyName").to_string();
                key_uri = s(first, "keyVaultUri").to_string();
            }
        }
        if key_name.is_empty() {
            key_name = ["keyName", "keyVaultKeyName", "keyIdentifier", "keyId"]
                .iter()
                .find_map(|k| enc.get(*k).and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
        }
        if key_uri.is_empty() {
            key_uri = ["keyVaultUri", "keyVaultUrl", "keyVaultKeyUri"]
                .iter()
                .find_map(|k| enc.get(*k).and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
        }
        let cmk = key_source.to_ascii_lowercase().contains("keyvault")
            || !key_name.is_empty()
            || !key_uri.is_empty();
        let require_infra = enc
            .get("requireInfrastructureEncryption")
            .and_then(Value::as_bool);
        let infra = if require_infra == Some(true) {
            "; infrastructure (double) encryption is enabled"
        } else {
            ""
        };
        let (status, detail) = if cmk {
            let key_desc = if !key_name.is_empty() {
                let desc = if key_uri.is_empty() {
                    key_name.clone()
                } else {
                    format!("{key_name} in {key_uri}")
                };
                a.names.insert(key_name.clone());
                desc
            } else if !key_uri.is_empty() {
                key_uri.clone()
            } else {
                "<missing key name>".to_string()
            };
            (
                Status::Info,
                format!(
                    "Service Bus namespace {name}{where_rg}: customer-managed Key Vault key {key_desc} is configured (key source {}); Azure Service Bus encrypts data at rest with Microsoft-managed keys wrapped by the customer-managed key; verify the Key Vault key type, custody and rotation{infra} (inferred)",
                    if key_source.is_empty() {
                        "<missing>"
                    } else {
                        key_source
                    }
                ),
            )
        } else if tier.eq_ignore_ascii_case("Premium")
            || sku_name.eq_ignore_ascii_case("Premium")
            || tier.is_empty()
        {
            (
                Status::Pq,
                format!(
                    "Service Bus namespace {name}{where_rg}: no customer-managed key is configured; Service Bus Premium encrypts data at rest with Microsoft-managed keys (Azure SSE){}; verify tier, key custody/rotation and customer-managed key requirements (inferred)",
                    if tier.is_empty() {
                        String::new()
                    } else {
                        format!(" on tier {tier}")
                    }
                ),
            )
        } else {
            (
                Status::Info,
                format!(
                    "Service Bus namespace {name}{where_rg}: tier {} is not Premium; customer-managed keys require Premium and at-rest encryption metadata is not reported for this tier; verify encryption requirements and tier (inferred)",
                    if tier.is_empty() { "<unknown>" } else { tier }
                ),
            )
        };
        a.rows.push(
            Finding::new(
                format!("Service Bus namespace {name} encryption"),
                status,
                detail,
            )
            .with_check("azure-servicebus-encryption"),
        );
    }

    let mut registries: Vec<&Value> = d.container_registries.iter().collect();
    registries.sort_by_key(|x| s(x, "name").to_string());
    for reg in registries {
        let name = s(reg, "name");
        if name.is_empty() {
            continue;
        }
        let id = s(reg, "id");
        let rg = id_part(id, "resourceGroups").unwrap_or("");
        a.names.insert(name.to_string());
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let where_rg = if rg.is_empty() {
            String::new()
        } else {
            format!(" (resource group {rg})")
        };
        let enc = prop(reg, "encryption");
        let status = s(enc, "status");
        let key_id = enc
            .get("keyVaultProperties")
            .and_then(|k| {
                [
                    "keyIdentifier",
                    "keyIdentifierId",
                    "keyVaultKeyUri",
                    "keyVaultKeyId",
                ]
                .iter()
                .find_map(|f| k.get(*f).and_then(Value::as_str))
            })
            .unwrap_or("");
        let (st, detail) = if !key_id.is_empty()
            || status.to_ascii_lowercase().contains("enabled")
                && enc.get("keyVaultProperties").is_some()
        {
            if !key_id.is_empty() {
                a.names.insert(last(key_id).to_string());
            }
            (
                Status::Info,
                format!(
                    "Container registry {name}{where_rg}: customer-managed Key Vault key {} is configured; ACR encrypts data at rest with AES-256, verify the Key Vault key type (RSA/EC/ML-DSA), custody and rotation (inferred)",
                    if key_id.is_empty() { "<missing key id>" } else { key_id }
                ),
            )
        } else {
            (
                Status::Pq,
                format!(
                    "Container registry {name}{where_rg}: ACR encrypts images and metadata at rest with AES-256 using platform-managed keys by default{}; verify key custody/rotation and any customer-managed key migration (inferred)",
                    if status.is_empty() {
                        String::new()
                    } else {
                        format!(" (encryption status {status})")
                    }
                ),
            )
        };
        a.rows.push(
            Finding::new(format!("Container registry {name} encryption"), st, detail)
                .with_check("azure-acr-encryption"),
        );
    }

    if let Some(sub) = &d.subscription {
        a.names.insert(sub.clone());
    }
    a.names.remove("");
    a.account = d.subscription.clone();
    a
}

/// The Azure rows' fixes.
pub fn remedy(f: &Finding) -> Option<Remedy> {
    let rg = |d: &str| {
        d.split("resource group ")
            .nth(1)
            .and_then(|r| r.split([')', ',', ';']).next())
            .unwrap_or("<resource group>")
            .to_string()
    };
    match (f.check.as_str(), f.status) {
        ("azure-appgw-policy", Status::NotPq) => {
            let name = f
                .layer
                .strip_prefix("Application Gateway ")?
                .split(' ')
                .next()?;
            let mut steps = vec![];
            if f.detail.contains("v1 SKUs") {
                steps.push(Step {
                    text: "Migrate the gateway to the v2 SKU (Standard_v2 or WAF_v2): v1 has no TLS 1.3. https://learn.microsoft.com/en-us/azure/application-gateway/migrate-v1-v2".into(),
                    code: None,
                });
            }
            steps.push(Step {
                text: "Use a TLS policy with TLS 1.3, the precondition for hybrid key exchange:".into(),
                code: Some(format!(
                    "az network application-gateway ssl-policy set --resource-group {} --gateway-name {name} --policy-type Predefined --name AppGwSslPolicy20220101",
                    rg(&f.detail)
                )),
            });
            steps.push(Step {
                text: "Microsoft documents no ML-KEM for Application Gateway yet: for post-quantum key exchange today, put Azure Front Door (Standard key exchange policy) in front of it.".into(),
                code: None,
            });
            Some(Remedy {
                summary: "The gateway can't offer TLS 1.3, so no hybrid key exchange either."
                    .into(),
                steps,
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        ("azure-afd-tls", Status::NotPq) => {
            let host = f
                .layer
                .strip_prefix("Front Door domain ")
                .unwrap_or("<domain>");
            Some(Remedy {
                summary: "The domain's TLS key exchange policy has no hybrid group: use Standard (the default), or add SecP256r1MLKEM768 / X25519MLKEM768 to its Custom list.".into(),
                steps: vec![
                    Step {
                        text: format!("In the portal: Front Door > Domains > {host} > TLS key exchange policy > Standard. In Bicep/ARM (Microsoft.Cdn/profiles/customDomains, api-version 2026-10-01 or later):"),
                        code: Some("tlsSettings: {\n  certificateType: '<as today>'\n  serverTlsGroupPolicy: 'Standard'\n}".into()),
                    },
                    Step {
                        text: "Keep a classical group in a Custom list if TLS 1.2 clients must still connect. https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy".into(),
                        code: None,
                    },
                ],
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        ("azure-appservice-tls", Status::Partial) => {
            let name = f.layer.rsplit(' ').next().unwrap_or("<app>");
            Some(Remedy {
                summary: "App Service's HTTPS is post-quantum, but this app also answers plain HTTP: turn on HTTPS Only.".into(),
                steps: vec![Step {
                    text: "Redirect HTTP to HTTPS:".into(),
                    code: Some(format!(
                        "az webapp update --resource-group {} --name {name} --https-only true",
                        rg(&f.detail)
                    )),
                }],
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        ("azure-keyvault-key", Status::NotPq | Status::Partial) => {
            let key = f.layer.strip_prefix("Key Vault key ")?;
            Some(Remedy {
                summary: format!("Key Vault key {key} uses a classical asymmetric key type: create a post-quantum key (ML-DSA for signing, ML-KEM for key establishment where the vault/HSM supports it) or use a symmetric AES-256 key for encryption at rest, rotate application references and re-encrypt/re-wrap data before retiring the old key."),
                steps: vec![
                    Step {
                        text: "Create or import the replacement key in the vault (or managed HSM), with the key type matching its use.".into(),
                        code: None,
                    },
                    Step {
                        text: "Rotate signing/encryption references and re-encrypt or re-wrap data; keep the old key enabled until old signatures/ciphertexts are migrated.".into(),
                        code: None,
                    },
                    Step {
                        text: "Verify the new key's type, key operations, rotation policy and access policy/role assignments.".into(),
                        code: None,
                    },
                ],
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        ("azure-sql-encryption", Status::NotPq) => {
            let rest = f.layer.strip_prefix("SQL database ")?;
            let (server, db) = rest
                .split_once('/')
                .map(|(s, d)| (s.trim(), d.strip_suffix(" encryption").unwrap_or(d).trim()))
                .unwrap_or(("<server>", rest.strip_suffix(" encryption").unwrap_or(rest)));
            Some(Remedy {
                summary: format!("SQL database {db} has Transparent Data Encryption disabled: enable TDE with AES-256 and verify the key protector."),
                steps: vec![
                    Step {
                        text: "Enable Transparent Data Encryption on the database:".into(),
                        code: Some(format!(
                            "az sql db tde set --resource-group {} --server {server} --database {db} --status Enabled",
                            rg(&f.detail)
                        )),
                    },
                    Step {
                        text: "Verify the TDE protector is a service-managed key or a customer-managed Key Vault key with rotation and correct custody; review backups/geo-replicas for encryption.".into(),
                        code: None,
                    },
                ],
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        ("azure-redis-encryption", Status::NotPq) => {
            let name = f
                .layer
                .strip_prefix("Redis cache ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!(
                    "Redis cache {name} uses a Basic/Standard C0/C1 SKU without disk encryption. Move to a cache size/tier with disk encryption or encrypt data in the application."
                ),
                steps: vec![
                    step("Choose a supported SKU/capacity (Basic/Standard C2+ or Premium/Enterprise) or Azure Managed Redis; Basic/Standard C0/C1 have no disk encryption."),
                    step("If data can be recreated, create a replacement cache and cut over applications; if not, export data and reload it into the replacement while data-at-rest requirements are met."),
                    step("Azure Cache for Redis is on a retirement timeline: prefer Azure Managed Redis with customer-managed key support where available, and encrypt sensitive values in the application because cached data is stored in memory."),
                ],
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        ("azure-storage-encryption", Status::NotPq) => {
            let name = f
                .layer
                .strip_prefix("Storage account ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("Storage account {name} has an encryption service disabled: enable Azure Storage encryption (AES-256) for every service and verify the key source/custody."),
                steps: vec![Step {
                    text: "Enable encryption for all storage services (blob, file, table, queue) in the storage account's Encryption settings (portal, ARM template or Terraform), using platform-managed keys or a customer-managed Key Vault key; then re-check the audit.".into(),
                    code: None,
                }],
                verify: Some("pq-doctor cloud azure --online".into()),
            })
        }
        _ => None,
    }
}

/// The ARM API host; Key Vault hosts are added per vault.
pub const ARM_HOST: &str = "management.azure.com";
const WHY: &str = "cloud azure: Azure API, called by the az CLI";

/// Gather everything through az: read-only list/show calls. `az account
/// show` failing (not signed in) stops the run; later calls become notes
/// (a Key Vault without read access to certificates, for one).
pub fn fetch(subscription: Option<&str>) -> Result<Data> {
    super::record([ARM_HOST.to_string()], WHY);
    let mut d = Data::default();
    let mut acct = vec!["account", "show", "-o", "json"];
    if let Some(sub) = subscription {
        acct.extend(["--subscription", sub]);
    }
    d.ingest(&super::run("az", &acct)?)?;
    let sub = d.subscription.clone().unwrap_or_default();
    let call = |d: &mut Data, args: &[&str]| -> Option<Value> {
        let mut all = args.to_vec();
        all.extend(["--subscription", sub.as_str(), "-o", "json"]);
        match super::run("az", &all) {
            Ok(v) => Some(v),
            Err(e) => {
                d.notes.push(format!(
                    "az {} failed: {e}",
                    args[..3.min(args.len())].join(" ")
                ));
                None
            }
        }
    };
    let add = |d: &mut Data, v: Option<Value>| {
        if let Some(v) = v {
            if let Err(e) = d.ingest(&v) {
                d.notes.push(e.to_string());
            }
        }
    };
    crate::progress::step("Listing Application Gateways");
    let v = call(&mut d, &["network", "application-gateway", "list"]);
    add(&mut d, v);
    crate::progress::step("Listing Front Door profiles");
    let v = call(&mut d, &["afd", "profile", "list"]);
    add(&mut d, v);
    let profiles: Vec<(String, String)> = d
        .afd_profiles
        .iter()
        .filter(|p| s(prop(p, "sku"), "name").ends_with("_AzureFrontDoor"))
        .map(|p| {
            (
                s(p, "name").to_string(),
                id_part(s(p, "id"), "resourceGroups")
                    .unwrap_or("")
                    .to_string(),
            )
        })
        .collect();
    for (name, rg) in &profiles {
        for what in ["endpoint", "custom-domain"] {
            let v = call(
                &mut d,
                &[
                    "afd",
                    what,
                    "list",
                    "--profile-name",
                    name,
                    "--resource-group",
                    rg,
                ],
            );
            add(&mut d, v);
        }
    }
    crate::progress::step("Listing App Service apps");
    let v = call(&mut d, &["webapp", "list"]);
    add(&mut d, v);
    crate::progress::step("Listing Storage accounts and managed disks");
    let v = call(&mut d, &["storage", "account", "list"]);
    add(&mut d, v);
    let v = call(&mut d, &["disk", "list"]);
    add(&mut d, v);
    crate::progress::step("Listing Cosmos DB accounts and Container Registries");
    let v = call(&mut d, &["cosmosdb", "list"]);
    add(&mut d, v);
    let v = call(&mut d, &["acr", "list"]);
    add(&mut d, v);
    crate::progress::step("Listing Redis caches and Service Bus namespaces");
    let v = call(&mut d, &["redis", "list"]);
    add(&mut d, v);
    let v = call(&mut d, &["servicebus", "namespace", "list"]);
    add(&mut d, v);
    crate::progress::step("Listing PostgreSQL and MySQL flexible servers");
    let v = call(&mut d, &["postgres", "flexible-server", "list"]);
    add(&mut d, v);
    let v = call(&mut d, &["mysql", "flexible-server", "list"]);
    add(&mut d, v);
    crate::progress::step("Listing Azure SQL servers, databases and TDE status");
    if let Some(servers) = call(&mut d, &["sql", "server", "list"]) {
        for server in servers.as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let name = s(server, "name");
            let rg = id_part(s(server, "id"), "resourceGroups").unwrap_or("");
            if name.is_empty() || rg.is_empty() {
                continue;
            }
            let dbs = match super::run(
                "az",
                &[
                    "sql",
                    "db",
                    "list",
                    "--server",
                    name,
                    "--resource-group",
                    rg,
                    "--subscription",
                    &sub,
                    "-o",
                    "json",
                ],
            ) {
                Ok(v) => v,
                Err(e) => {
                    d.notes
                        .push(format!("az sql db list --server {name} failed: {e}"));
                    continue;
                }
            };
            for db in dbs.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                let dbname = s(db, "name");
                if dbname.is_empty() || dbname.eq_ignore_ascii_case("master") {
                    continue;
                }
                let args = [
                    "sql",
                    "db",
                    "tde",
                    "show",
                    "--server",
                    name,
                    "--resource-group",
                    rg,
                    "--database",
                    dbname,
                    "--subscription",
                    &sub,
                    "-o",
                    "json",
                ];
                match super::run("az", &args) {
                    Ok(mut tde) => {
                        if let Some(obj) = tde.as_object_mut() {
                            obj.entry("serverName")
                                .or_insert_with(|| Value::String(name.to_string()));
                            obj.entry("resourceGroup")
                                .or_insert_with(|| Value::String(rg.to_string()));
                            obj.entry("databaseName")
                                .or_insert_with(|| Value::String(dbname.to_string()));
                        }
                        add(&mut d, Some(tde));
                    }
                    Err(e) => d.notes.push(format!(
                        "az sql db tde show --server {name} --database {dbname} failed: {e}"
                    )),
                }
            }
        }
    }
    crate::progress::step("Listing Key Vault certificates and keys");
    let vaults = call(&mut d, &["keyvault", "list"]).unwrap_or_default();
    for vault in vaults.as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let name = s(vault, "name");
        let uri = ps(vault, "vaultUri");
        let host = uri
            .strip_prefix("https://")
            .map(|h| h.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("{name}.vault.azure.net"));
        super::record([host], WHY);
        match super::run(
            "az",
            &[
                "keyvault",
                "certificate",
                "list",
                "--vault-name",
                name,
                "-o",
                "json",
            ],
        ) {
            Ok(list) => {
                for c in list.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                    // `show` (metadata and policy, never the private key).
                    let id = s(c, "id");
                    let v = super::run(
                        "az",
                        &["keyvault", "certificate", "show", "--id", id, "-o", "json"],
                    )
                    .unwrap_or_else(|_| c.clone());
                    add(&mut d, Some(v));
                }
            }
            Err(e) => d.notes.push(format!(
                "Key Vault {name}: certificates not readable ({e}); the Key Vault Reader role (RBAC vaults) or list/get on certificates (access policies) is needed."
            )),
        }
        match super::run(
            "az",
            &["keyvault", "key", "list", "--vault-name", name, "-o", "json"],
        ) {
            Ok(keys) => {
                for k in keys.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                    let kid = match (s(k, "kid"), s(k, "id")) {
                        ("", id) => id,
                        (kid, _) => kid,
                    };
                    if kid.is_empty() {
                        continue;
                    }
                    match super::run(
                        "az",
                        &["keyvault", "key", "show", "--id", kid, "-o", "json"],
                    ) {
                        Ok(mut v) => {
                            let key_name = last(kid);
                            if let Ok(policy) = super::run(
                                "az",
                                &[
                                    "keyvault",
                                    "key",
                                    "rotation-policy",
                                    "show",
                                    "--vault-name",
                                    name,
                                    "--name",
                                    key_name,
                                    "-o",
                                    "json",
                                ],
                            ) {
                                if let Some(obj) = v.as_object_mut() {
                                    obj.insert("rotationPolicy".into(), policy);
                                }
                            }
                            add(&mut d, Some(v));
                        }
                        Err(e) => d.notes.push(format!(
                            "Key Vault {name}: key {kid} not readable ({e}); the Key Vault Reader role (RBAC vaults) or key list/get permission is needed."
                        )),
                    }
                }
            }
            Err(e) => d.notes.push(format!(
                "Key Vault {name}: keys not readable ({e}); the Key Vault Reader role (RBAC vaults) or key list permission is needed."
            )),
        }
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(name: &str) -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cloud/azure")
            .join(name);
        serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
    }

    fn data() -> Data {
        let mut d = Data::default();
        for f in [
            "account-show.json",
            "network-application-gateway-list.json",
            "afd-profile-list.json",
            "afd-endpoint-list.shop-fd.json",
            "afd-custom-domain-list.shop-fd.json",
            "webapp-list.json",
            "keyvault-certificate-show.shop-kv.json",
            "keyvault-key-show.shop-kv.rsa.json",
            "keyvault-key-show.shop-kv.oct.json",
            "storage-account-list.json",
            "disk-list.json",
            "sql-server-list.json",
            "sql-database-list.shop-sql.json",
            "sql-tde-show.shop-sql.shop-db.json",
            "sql-tde-show.shop-sql.legacy-sql-db.json",
            "cosmosdb-list.json",
            "postgres-flexible-server-list.json",
            "mysql-flexible-server-list.json",
            "acr-list.json",
            "redis-list.json",
            "servicebus-namespace-list.json",
        ] {
            d.ingest(&fixture(f)).unwrap();
        }
        d
    }

    const NOW: i64 = 1_796_489_003; // 2026-12-06

    #[test]
    fn verdicts_per_service() {
        let a = analyse(&data(), NOW);
        let rows: Vec<(&str, Status)> = a
            .rows
            .iter()
            .map(|f| (f.layer.as_str(), f.status))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("Application Gateway shop-agw TLS policy", Status::Unknown),
                (
                    "Application Gateway shop-agw SSL profile legacy-clients",
                    Status::NotPq
                ),
                ("Application Gateway old-agw TLS policy", Status::NotPq),
                (
                    "Front Door endpoint shop-fd-ep-abc123.z01.azurefd.net",
                    Status::Pq
                ),
                ("Front Door domain legacy.example.com", Status::NotPq),
                ("Front Door domain shop.example.com", Status::Pq),
                ("Front Door domain strict.example.com", Status::Pq),
                ("Function app shop-jobs", Status::Unknown),
                ("App Service shop-web", Status::Partial),
                ("App Service shop-web-ase", Status::Unknown),
                ("Key Vault certificate shop.example.com", Status::Info),
                ("Key Vault key shop-aes", Status::Info),
                ("Key Vault key shop-rsa", Status::NotPq),
                ("Storage account shopkvstorage encryption", Status::Info),
                ("Storage account shopstorage encryption", Status::Pq),
                ("Managed disk shop-data encryption", Status::Pq),
                ("Managed disk shop-keys encryption", Status::Info),
                (
                    "SQL database shop-sql/legacy-sql-db encryption",
                    Status::NotPq
                ),
                ("SQL database shop-sql/shop-db encryption", Status::Pq),
                ("Cosmos DB account shop-cosmos encryption", Status::Pq),
                ("Cosmos DB account shop-cosmos-cmk encryption", Status::Info),
                ("MySQL flexible server shop-mysql encryption", Status::Pq),
                (
                    "MySQL flexible server shop-mysql-cmk encryption",
                    Status::Info
                ),
                ("PostgreSQL flexible server shop-pg encryption", Status::Pq),
                (
                    "PostgreSQL flexible server shop-pg-cmk encryption",
                    Status::Info
                ),
                ("Redis cache legacy-redis encryption", Status::NotPq),
                ("Redis cache shop-redis encryption", Status::Pq),
                ("Service Bus namespace shop-bus encryption", Status::Pq),
                (
                    "Service Bus namespace shop-bus-cmk encryption",
                    Status::Info
                ),
                ("Container registry shopacr encryption", Status::Pq),
                ("Container registry shopacr-cmk encryption", Status::Info),
            ]
        );
        assert!(
            a.rows[0].detail.contains("default AppGwSslPolicy20220101"),
            "{}",
            a.rows[0].detail
        );
        assert!(a.rows[2].detail.contains("v1 SKUs"));
        assert!(
            a.rows[6].detail.contains("SecP384r1MLKEM1024"),
            "{}",
            a.rows[6].detail
        );
        assert!(a.rows[8].detail.contains("plain HTTP"));
        assert!(
            a.rows[10].detail.starts_with("RSA-2048, expires 2027-"),
            "{}",
            a.rows[10].detail
        );
        assert!(a.rows[11].detail.contains("symmetric key type"));
        assert!(a.rows[12].detail.contains("classical RSA/EC"));
        assert!(a.rows[12].detail.contains("kty RSA"));
        assert!(a.rows[12].detail.contains("rotation policy configured"));
        assert!(a.rows[13].detail.contains("customer-managed Key Vault key"));
        assert!(a.rows[14]
            .detail
            .contains("platform-managed Microsoft.Storage"));
        assert!(a.rows[15]
            .detail
            .contains("EncryptionAtRestWithPlatformKey"));
        assert!(a.rows[16].detail.contains("customer-managed Key Vault key"));
        assert_eq!(
            a.account.as_deref(),
            Some("00000000-1111-2222-3333-444444444444")
        );
        assert!(a.names.contains("shop-rg") && a.names.contains("shop-kv"));
        assert!(
            a.notes.iter().any(|n| n.contains("Standard_Microsoft")),
            "{:?}",
            a.notes
        );
        assert!(
            a.notes.iter().any(|n| n.contains("http-only-agw")),
            "{:?}",
            a.notes
        );
        let hosts: Vec<&str> = a.targets.iter().map(|t| t.host.as_str()).collect();
        assert!(hosts.contains(&"shop-fd-ep-abc123.z01.azurefd.net"));
        assert!(hosts.contains(&"shop-web.azurewebsites.net"));
        assert!(hosts.contains(&"www.example.com"));
    }

    #[test]
    fn remedies() {
        let a = analyse(&data(), NOW);
        let r = remedy(&a.rows[1]).unwrap();
        assert!(r.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("--resource-group shop-rg --gateway-name shop-agw"));
        let r = remedy(&a.rows[2]).unwrap();
        assert!(r.steps[0].text.contains("v2 SKU"));
        assert!(remedy(&a.rows[4]).unwrap().steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("serverTlsGroupPolicy: 'Standard'"));
        assert!(remedy(&a.rows[8]).unwrap().steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("--name shop-web --https-only true"));
        assert!(remedy(&a.rows[0]).is_none() && remedy(&a.rows[5]).is_none());
        let key = remedy(&a.rows[12]).unwrap();
        assert!(key.summary.contains("shop-rsa"));
        assert!(remedy(&a.rows[11]).is_none());
        assert!(remedy(&a.rows[13]).is_none() && remedy(&a.rows[14]).is_none());
    }

    #[test]
    fn sovereign_clouds_are_unknown_for_app_service() {
        let mut d = data();
        d.environment = Some("AzureUSGovernment".into());
        let a = analyse(&d, NOW);
        let web = a
            .rows
            .iter()
            .find(|f| f.layer == "App Service shop-web")
            .unwrap();
        assert_eq!(web.status, Status::Unknown);
    }

    #[test]
    fn policies() {
        assert!(
            appgw_policy(
                &json!({"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101S"}),
                ""
            )
            .1
        );
        assert!(
            !appgw_policy(
                &json!({"policyType": "Predefined", "policyName": "AppGwSslPolicy20170401S"}),
                ""
            )
            .1
        );
        assert!(
            appgw_policy(
                &json!({"policyType": "CustomV2", "minProtocolVersion": "TLSv1_3"}),
                ""
            )
            .1
        );
        assert!(
            !appgw_policy(
                &json!({"policyType": "Custom", "minProtocolVersion": "TLSv1_2"}),
                ""
            )
            .1
        );
        assert!(!appgw_policy(&Value::Null, "").1);
        assert!(appgw_policy(&Value::Null, "AppGwSslPolicy20220101").1);
        assert_eq!(key_vault_key_assessment("RSA").0, Status::NotPq);
        assert_eq!(key_vault_key_assessment("RSA-HSM").0, Status::NotPq);
        assert_eq!(key_vault_key_assessment("EC").0, Status::NotPq);
        assert_eq!(key_vault_key_assessment("EC-HSM").0, Status::NotPq);
        assert_eq!(key_vault_key_assessment("oct").0, Status::Info);
        assert_eq!(key_vault_key_assessment("ML-DSA").0, Status::Pq);
        assert_eq!(key_vault_key_assessment("ML-KEM").0, Status::Pq);
        assert_eq!(key_vault_key_assessment("").0, Status::Info);
        assert_eq!(key_vault_key_assessment("something").0, Status::Info);
    }

    #[test]
    fn input_is_recognised() {
        let mut d = Data::default();
        d.ingest(&json!([])).unwrap();
        d.ingest(&json!([{"type": "Microsoft.KeyVault/vaults", "name": "v"}]))
            .unwrap();
        assert!(d.ingest(&json!([{"name": "x"}])).is_err());
        assert!(d.ingest(&json!("x")).is_err());
        // A `list` entry doesn't replace a `show` one.
        let show = json!({"id": "https://kv1.vault.azure.net/certificates/c/v1", "policy": {"keyProperties": {"keyType": "EC", "curve": "P-384"}}});
        let list = json!([{"id": "https://kv1.vault.azure.net/certificates/c", "name": "c"}]);
        d.ingest(&show).unwrap();
        d.ingest(&list).unwrap();
        assert!(d.kv_certs["https://kv1.vault.azure.net/certificates/c"]
            .get("policy")
            .is_some());
        d.ingest(&json!({"key": {"kid": "https://kv1.vault.azure.net/keys/k", "kty": "RSA"}, "attributes": {"enabled": true}}))
            .unwrap();
        assert_eq!(d.kv_keys.len(), 1);
        d.ingest(&json!([{"type": "Microsoft.Storage/storageAccounts", "name": "sa", "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/sa"}]))
            .unwrap();
        assert_eq!(d.storage_accounts.len(), 1);
        d.ingest(&json!([{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cache/Redis/c", "name": "c", "type": "Microsoft.Cache/Redis", "sku": {"name": "Standard", "capacity": 2}}]))
            .unwrap();
        assert_eq!(d.redis_caches.len(), 1);
        d.ingest(&json!([{"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/n", "name": "n", "type": "Microsoft.ServiceBus/Namespaces", "sku": {"name": "Premium", "tier": "Premium"}}]))
            .unwrap();
        assert_eq!(d.servicebus_namespaces.len(), 1);
    }
}
