//! Deployment runtime image inference for `pq-doctor code`.
//!
//! Source scans cannot execute a container, but a Dockerfile's `FROM` lines
//! and a Compose file's service images say which runtime stack will run. This
//! module reads those declarations and marks only what the image tag itself
//! supports (always as inferred evidence: verify the built image with
//! `pq-doctor image` or `pq-doctor scan`).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::report::Status;

#[derive(Debug, Clone)]
pub(crate) struct DockerStage {
    pub path: String,
    pub line: usize,
    pub image: String,
    pub stage: Option<String>,
    pub final_stage: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ComposeImage {
    pub path: String,
    pub line: usize,
    pub service: String,
    pub image: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Assessment {
    pub status: Status,
    pub note: String,
}

fn inferred(s: impl Into<String>) -> String {
    format!("{} (inferred)", s.into())
}

/// Legacy Laravel Sail Dockerfiles (`docker/8.3/Dockerfile`), Playwright and
/// script helpers are not the deployed runtime when the repository has its
/// own root Dockerfile/Compose setup. Still scanned for pins elsewhere when
/// applicable; here they are listed as ignored deployment scaffolding.
pub(crate) fn is_deploy_scaffolding(lower: &str) -> bool {
    if lower.starts_with("scripts/") || lower.starts_with("tools/") {
        return true;
    }
    let parts: Vec<&str> = lower.split('/').collect();
    parts.len() >= 3
        && parts[0] == "docker"
        && parts[1].chars().next().is_some_and(|c| c.is_ascii_digit())
        && lower.ends_with("dockerfile")
}

/// Scripts under these roots are developer/CI tooling, not the deployed app
/// runtime that `python`/`bash` TLS rows describe.
pub(crate) fn is_tooling_path(lower: &str) -> bool {
    let first = lower.split('/').next().unwrap_or(lower);
    matches!(
        first,
        "scripts" | "tools" | "docker" | "dev" | "ci" | ".husky"
    )
}

pub(crate) fn scan_dockerfile(path: &str, text: &str) -> Vec<DockerStage> {
    let mut stages: Vec<DockerStage> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("from") {
            continue;
        }
        let mut image = None;
        let mut stage = None;
        let mut after_as = false;
        for token in tokens {
            if after_as {
                stage = Some(token.trim_end_matches(',').to_string());
                break;
            }
            if token.starts_with("--") {
                continue;
            }
            if token.eq_ignore_ascii_case("as") {
                after_as = true;
                continue;
            }
            if image.is_none() {
                image = Some(token.to_string());
            }
        }
        if let Some(image) = image {
            stages.push(DockerStage {
                path: path.to_string(),
                line: i + 1,
                image,
                stage,
                final_stage: false,
            });
        }
    }
    if let Some(last) = stages.last_mut() {
        last.final_stage = true;
    }
    stages
}

/// The PDO driver the image explicitly installs, e.g. `pdo_pgsql`.
pub(crate) fn php_pdo_driver(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for (token, driver) in [
        ("pdo_pgsql", "PostgreSQL (pdo_pgsql)"),
        ("pdo_sqlsrv", "SQL Server (pdo_sqlsrv)"),
        ("pdo_mysql", "MySQL (pdo_mysql)"),
    ] {
        if lower.contains(token) {
            return Some(driver);
        }
    }
    None
}

pub(crate) fn scan_compose(path: &str, text: &str) -> Vec<ComposeImage> {
    let mut out = Vec::new();
    let mut service = String::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if indent == 2
            && trimmed.ends_with(':')
            && !trimmed.contains(' ')
            && !trimmed.starts_with('-')
        {
            service = trimmed
                .trim_end_matches(':')
                .trim_matches(['\'', '"'])
                .to_string();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("image:") {
            let image = rest
                .trim()
                .trim_matches(['\'', '"'])
                .split_whitespace()
                .next()
                .unwrap_or("");
            if !image.is_empty() {
                out.push(ComposeImage {
                    path: path.to_string(),
                    line: i + 1,
                    service: if service.is_empty() {
                        "service".into()
                    } else {
                        service.clone()
                    },
                    image: image.to_string(),
                });
            }
        }
    }
    out
}

fn split_image(image: &str) -> (String, String) {
    let no_digest = image.split('@').next().unwrap_or(image);
    match no_digest.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => {
            (repo.to_ascii_lowercase(), tag.to_ascii_lowercase())
        }
        _ => (no_digest.to_ascii_lowercase(), "latest".to_string()),
    }
}

fn alpine_version(tag: &str) -> Option<(u32, u32)> {
    let rest = tag.split("alpine").nth(1)?;
    let mut parts = rest.split('.');
    let major = parts
        .next()?
        .trim_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .ok()?;
    let minor = parts
        .next()?
        .trim_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .ok()?;
    Some((major, minor))
}

fn channel_version(tag: &str) -> Option<(u32, Option<u32>)> {
    let version = tag.split('-').next()?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|p| p.parse().ok());
    Some((major, minor))
}

fn postgres_major(tag: &str) -> Option<u32> {
    let rest = tag.strip_prefix("pg").unwrap_or(tag);
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// Compact Post-Quantum Index v1 data, used by `pq-doctor code --online` to
/// annotate Dockerfile/Compose images with measured verdicts.
#[derive(Debug, Clone, Default)]
pub(crate) struct Index {
    products: BTreeMap<String, IndexProduct>,
}

#[derive(Debug, Clone)]
struct IndexProduct {
    name: String,
    versions: Vec<IndexVersion>,
}

#[derive(Debug, Clone)]
struct IndexVersion {
    version: String,
    state: String,
    headline: String,
    key_exchange: String,
    last_tested: String,
    url: String,
}

#[derive(Debug, Clone)]
pub(crate) struct IndexMatch {
    pub(crate) product: String,
    pub(crate) version: String,
    pub(crate) state: String,
    pub(crate) headline: String,
    pub(crate) key_exchange: String,
    pub(crate) last_tested: String,
    pub(crate) url: String,
}

impl Index {
    pub(crate) fn from_json(text: &str) -> std::result::Result<Self, String> {
        let data: Value = serde_json::from_str(text)
            .map_err(|err| format!("invalid Post-Quantum Index JSON: {err}"))?;
        let products = data
            .get("products")
            .and_then(Value::as_array)
            .ok_or_else(|| "Post-Quantum Index JSON has no products array".to_string())?;
        let mut out = BTreeMap::new();
        for product in products {
            let Some(id) = product.get("id").and_then(Value::as_str) else {
                continue;
            };
            let name = product
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(id)
                .to_string();
            let mut versions = Vec::new();
            for version in product
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(line) = version.get("version").and_then(Value::as_str) else {
                    continue;
                };
                versions.push(IndexVersion {
                    version: line.to_string(),
                    state: version
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    headline: version
                        .get("headline")
                        .and_then(Value::as_str)
                        .unwrap_or("Untested")
                        .to_string(),
                    key_exchange: version
                        .get("key_exchange")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    last_tested: version
                        .get("last_tested")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .chars()
                        .take(10)
                        .collect(),
                    url: version
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
            out.insert(id.to_ascii_lowercase(), IndexProduct { name, versions });
        }
        Ok(Self { products: out })
    }

    pub(crate) fn lookup_image(&self, image: &str) -> Option<IndexMatch> {
        let (repo, tag) = split_image(image);
        let product_id = product_id_for_repo(&repo)?;
        let product = self.products.get(product_id)?;
        let mut best: Option<&IndexVersion> = None;
        for version in &product.versions {
            if tag_matches_version(&tag, &version.version)
                && best.is_none_or(|current| version.version.len() > current.version.len())
            {
                best = Some(version);
            }
        }
        let version = best?;
        Some(IndexMatch {
            product: product.name.clone(),
            version: version.version.clone(),
            state: version.state.clone(),
            headline: version.headline.clone(),
            key_exchange: version.key_exchange.clone(),
            last_tested: version.last_tested.clone(),
            url: version.url.clone(),
        })
    }
}

fn tag_matches_version(tag: &str, version: &str) -> bool {
    let tag = tag.trim_start_matches('v');
    let version = version.trim_start_matches('v');
    if tag == version {
        return true;
    }
    tag.strip_prefix(version)
        .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('-') || rest.starts_with('_'))
}

/// Official image repositories whose builds correspond to a measured index product.
/// Library images are listed without a namespace; vendor images require their exact
/// repository so a third-party rebuild is not mistaken for the measured artifact.
fn product_id_for_repo(repo: &str) -> Option<&'static str> {
    let repo = repo
        .strip_prefix("docker.io/")
        .unwrap_or(repo)
        .strip_prefix("index.docker.io/")
        .unwrap_or(repo);
    let repo = repo.strip_prefix("library/").unwrap_or(repo);
    match repo {
        "hashicorp/consul" => return Some("consul"),
        "hashicorp/vault" => return Some("vault"),
        "apache/kafka" => return Some("kafka"),
        "clickhouse/clickhouse-server" => return Some("clickhouse"),
        "envoyproxy/envoy" => return Some("envoy"),
        "curlimages/curl" => return Some("curl"),
        "denoland/deno" => return Some("deno"),
        "valkey/valkey" => return Some("valkey"),
        "rockylinux/rockylinux" => return Some("rocky-linux"),
        "opensuse/leap" => return Some("opensuse-leap"),
        "gcr.io/etcd-development/etcd" | "registry.k8s.io/etcd" | "quay.io/coreos/etcd" => {
            return Some("etcd")
        }
        "mcr.microsoft.com/dotnet/aspnet"
        | "mcr.microsoft.com/dotnet/runtime"
        | "mcr.microsoft.com/dotnet/sdk" => return Some("dotnet"),
        _ => {}
    }
    if repo.contains('/') {
        return None;
    }
    match repo {
        "alpine" => Some("alpine"),
        "amazonlinux" => Some("amazon-linux"),
        "archlinux" => Some("arch-linux"),
        "httpd" => Some("apache-httpd"),
        "caddy" => Some("caddy"),
        "dart" => Some("dart"),
        "debian" => Some("debian"),
        "eclipse-temurin" => Some("java"),
        "elixir" => Some("elixir"),
        "erlang" => Some("erlang"),
        "fedora" => Some("fedora"),
        "golang" => Some("go"),
        "haproxy" => Some("haproxy"),
        "mariadb" => Some("mariadb"),
        "mongo" => Some("mongodb"),
        "mysql" => Some("mysql"),
        "nats" => Some("nats"),
        "nginx" => Some("nginx"),
        "node" => Some("node"),
        "perl" => Some("perl"),
        "php" => Some("php"),
        "postgres" => Some("postgresql"),
        "python" => Some("python"),
        "rabbitmq" => Some("rabbitmq"),
        "redis" => Some("redis"),
        "ruby" => Some("ruby"),
        "rust" => Some("rust"),
        "traefik" => Some("traefik"),
        "ubuntu" => Some("ubuntu"),
        _ => None,
    }
}

/// Assess a Dockerfile/Compose image, preferring a measured Post-Quantum Index
/// verdict when one is loaded and matches the image's product version line.
pub(crate) fn assess_image_with_index(
    image: &str,
    build_stage: bool,
    index: Option<&Index>,
) -> Assessment {
    if let Some(hit) = index.and_then(|idx| idx.lookup_image(image)) {
        let mut status = match hit.state.as_str() {
            "ready" => Status::Pq,
            "not_ready" => Status::NotPq,
            _ => Status::Info,
        };
        let kex = if hit.key_exchange.is_empty() {
            String::new()
        } else {
            format!(" ({})", hit.key_exchange)
        };
        let date = if hit.last_tested.is_empty() {
            String::new()
        } else {
            format!(" on {}", hit.last_tested)
        };
        let note = match hit.state.as_str() {
            "ready" => format!(
                "Post-Quantum Index: {} {} measured {}{} {}; evidence: {}",
                hit.product, hit.version, hit.headline, kex, date, hit.url
            ),
            "not_ready" => format!(
                "Post-Quantum Index: {} {} measured {}{} {}; evidence: {}",
                hit.product, hit.version, hit.headline, kex, date, hit.url
            ),
            "after_config" => format!(
                "Post-Quantum Index: {} {} measured {}{} {}; the default image needs the documented setting; evidence: {}",
                hit.product, hit.version, hit.headline, kex, date, hit.url
            ),
            _ => format!(
                "Post-Quantum Index: {} {} has no conclusive measured verdict ({}); evidence: {}",
                hit.product, hit.version, hit.headline, hit.url
            ),
        };
        if build_stage {
            status = Status::Info;
        }
        return Assessment {
            status,
            note: inferred(format!(
                "{note}; verify the built image with pq-doctor image/scan ({image})"
            )),
        };
    }
    assess_image(image, build_stage)
}

/// What an image tag implies about its TLS stack, as inferred source
/// evidence. Unknown/custom images are `Info`, never `Unknown`.
pub(crate) fn assess_image(image: &str, build_stage: bool) -> Assessment {
    let (repo, tag) = split_image(image);
    let name = repo.rsplit('/').next().unwrap_or(&repo);
    let mut a = if repo == "php" || name == "php" {
        if tag.contains("trixie") {
            Assessment {
                status: Status::Pq,
                note: inferred(format!(
                    "official PHP image on Debian 13 trixie: OpenSSL 3.5+ supports hybrid ML-KEM; verify with pq-doctor image/scan ({image})"
                )),
            }
        } else if tag.contains("bookworm") || tag.contains("bullseye") || tag.contains("buster") {
            let debian = if tag.contains("bookworm") {
                "Debian 12 bookworm (OpenSSL 3.0)"
            } else if tag.contains("bullseye") {
                "Debian 11 bullseye (OpenSSL 1.1.1)"
            } else {
                "Debian 10 buster (OpenSSL 1.1.1)"
            };
            Assessment {
                status: Status::NotPq,
                note: inferred(format!(
                    "official PHP image on {debian}, which has no ML-KEM; use a trixie/OpenSSL 3.5+ base such as php:{}-trixie ({image})",
                    tag.split('-').next().unwrap_or(&tag)
                )),
            }
        } else if tag.contains("alpine") {
            match alpine_version(&tag) {
                Some((major, minor)) if (major, minor) >= (3, 22) => Assessment {
                    status: Status::Pq,
                    note: inferred(format!(
                        "official PHP image on Alpine {major}.{minor} (OpenSSL 3.5+ has ML-KEM); verify with pq-doctor image/scan ({image})"
                    )),
                },
                Some((major, minor)) => Assessment {
                    status: Status::NotPq,
                    note: inferred(format!(
                        "official PHP image on Alpine {major}.{minor} (OpenSSL before 3.5 has no ML-KEM); use Alpine 3.22+ or Debian trixie ({image})"
                    )),
                },
                None => Assessment {
                    status: Status::Info,
                    note: format!(
                        "official PHP image {image}: Alpine variant not pinned; use Alpine 3.22+ / OpenSSL 3.5+ and verify with pq-doctor image"
                    ),
                },
            }
        } else {
            Assessment {
                status: Status::Info,
                note: format!(
                    "official PHP image {image}: tag does not pin the Debian/OpenSSL variant (current official 8.x tags default to Debian trixie / OpenSSL 3.5+, but can move); pin php:{}-trixie or a digest and verify with pq-doctor image/scan",
                    tag.split('-').next().unwrap_or(&tag)
                ),
            }
        }
    } else if repo == "node" || name == "node" {
        let target = crate::version_table::NODE_ADVICE;
        let note = match channel_version(&tag) {
            Some((major, Some(minor)))
                if crate::version_table::evaluate_version("node", &format!("{major}.{minor}")).unwrap_or(false) =>
            {
                format!(
                    "Node {major}.{minor} bundles OpenSSL 3.5+ (ML-KEM capable); verify with pq-doctor image/scan ({image})"
                )
            }
            Some((major, Some(minor))) => format!(
                "Node {major}.{minor} may bundle OpenSSL before 3.5 ({target} needed for ML-KEM) ({image})"
            ),
            _ => format!(
                "Node image {image} bundles its own OpenSSL; exact patch decides ({target} has OpenSSL 3.5+); pin an exact version or digest ({image})"
            ),
        };
        Assessment {
            status: Status::Info,
            note,
        }
    } else if repo == "debian" || name == "debian" {
        if tag.contains("trixie") || tag.contains("forky") || tag.contains("sid") {
            Assessment {
                status: Status::Pq,
                note: inferred(format!(
                    "Debian 13+ image: OpenSSL 3.5+ supports hybrid ML-KEM ({image})"
                )),
            }
        } else if tag.contains("bookworm") || tag.contains("bullseye") || tag.contains("buster") {
            Assessment {
                status: Status::NotPq,
                note: inferred(format!(
                    "Debian image {image} ships OpenSSL before 3.5 (no ML-KEM); use trixie or OpenSSL 3.5+"
                )),
            }
        } else {
            Assessment {
                status: Status::Info,
                note: format!("Debian image {image}: distro release not pinned; verify OpenSSL version with pq-doctor image"),
            }
        }
    } else if repo == "ubuntu" || name == "ubuntu" {
        if tag.starts_with("26.04") || tag.starts_with("26.10") {
            Assessment {
                status: Status::Pq,
                note: inferred(format!(
                    "Ubuntu 26.04+ image ships OpenSSL 3.5+ (ML-KEM capable) ({image})"
                )),
            }
        } else if tag.starts_with("24.04") || tag.starts_with("22.04") || tag.starts_with("20.04") {
            Assessment {
                status: Status::NotPq,
                note: inferred(format!(
                    "Ubuntu image {image} ships OpenSSL before 3.5 (no ML-KEM); use Ubuntu 26.04+ or another OpenSSL 3.5+ base"
                )),
            }
        } else {
            Assessment {
                status: Status::Info,
                note: format!("Ubuntu image {image}: release not pinned; verify OpenSSL version with pq-doctor image"),
            }
        }
    } else if repo == "postgres"
        || name == "postgres"
        || repo.starts_with("pgvector/")
        || name == "pgvector"
    {
        match postgres_major(&tag) {
            Some(major) if major < 18 => Assessment {
                status: Status::NotPq,
                note: inferred(format!(
                    "PostgreSQL {major} image ({image}): before PostgreSQL 18 (ssl_groups), the server takes a single curve and cannot negotiate multi-group hybrid ML-KEM even on OpenSSL 3.5+; upgrade to PostgreSQL 18+ or put a PQ-capable proxy in front"
                )),
            },
            Some(major) => Assessment {
                status: Status::Info,
                note: format!(
                    "PostgreSQL {major} image {image}: supports ssl_groups, but the server curve/OpenSSL settings still decide; verify with pq-doctor probe/scan"
                ),
            },
            None => Assessment {
                status: Status::Info,
                note: format!("PostgreSQL image {image}: version not pinned; verify with pq-doctor probe/scan"),
            },
        }
    } else if repo == "composer" || name == "composer" {
        Assessment {
            status: Status::Info,
            note: format!("composer helper image {image}: build-time dependency installer, not a runtime TLS endpoint"),
        }
    } else if repo == "redis" || name == "redis" {
        Assessment {
            status: Status::Info,
            note: format!(
                "Redis image {image}: TLS depends on redis-server config; config/database.php has no TLS scheme by default; use TLS in production and probe it"
            ),
        }
    } else if repo == "scratch" {
        Assessment {
            status: Status::Info,
            note: "scratch image: static binary, no TLS library in the image; inspect the binary's TLS stack".into(),
        }
    } else {
        Assessment {
            status: Status::Info,
            note: format!(
                "image {image}: TLS stack not inferred from its tag; inspect with `pq-doctor image` or run pq-doctor scan inside the container"
            ),
        }
    };
    if build_stage {
        a.status = Status::Info;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dockerfile_stages_and_compose_images() {
        let stages = scan_dockerfile(
            "Dockerfile",
            "FROM node:22-bookworm AS assets\nRUN yarn build\nFROM php:8.3-fpm\nRUN docker-php-ext-install pdo pdo_pgsql\n",
        );
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0].image, "node:22-bookworm");
        assert!(!stages[0].final_stage);
        assert_eq!(stages[1].image, "php:8.3-fpm");
        assert!(stages[1].final_stage);
        let imgs = scan_compose(
            "docker-compose.yml",
            "services:\n  db:\n    image: pgvector/pgvector:pg16\n  redis:\n    image: 'redis:alpine'\n",
        );
        assert_eq!(imgs.len(), 2);
        assert_eq!(
            (imgs[0].service.as_str(), imgs[0].image.as_str()),
            ("db", "pgvector/pgvector:pg16")
        );
    }

    #[test]
    fn consults_the_post_quantum_index_for_images() {
        let index = Index::from_json(
            r#"{"products":[
              {"id":"nginx","name":"nginx","versions":[
                {"version":"1.31","state":"ready","headline":"PQ ready by default","key_exchange":"X25519MLKEM768","last_tested":"2026-12-27T00:19:14+00:00","url":"https://postquantumindex.org/nginx/1.31/"}
              ]},
              {"id":"postgresql","name":"PostgreSQL","versions":[
                {"version":"18","state":"after_config","headline":"PQ ready after configuration","key_exchange":"X25519MLKEM768","last_tested":"2026-12-27T00:09:40+00:00","url":"https://postquantumindex.org/postgresql/18/"},
                {"version":"17","state":"not_ready","headline":"Not PQ ready","key_exchange":"secp256r1","last_tested":"2026-12-27T00:09:40+00:00","url":"https://postquantumindex.org/postgresql/17/"}
              ]}
            ]}"#,
        )
        .unwrap();
        let hit = index.lookup_image("nginx:1.31.11").unwrap();
        assert_eq!(hit.product, "nginx");
        assert_eq!(hit.version, "1.31");
        assert!(index.lookup_image("bitnami/nginx:1.31.11").is_none());
        assert!(index.lookup_image("nginx:1.27").is_none());

        let ready = assess_image_with_index("nginx:1.31.11", false, Some(&index));
        assert_eq!(ready.status, Status::Pq);
        assert!(ready.note.contains("Post-Quantum Index"));
        assert!(ready.note.contains("X25519MLKEM768"));
        assert!(ready.note.contains("2026-12-27"));

        let not_ready = assess_image_with_index("postgres:17-alpine", false, Some(&index));
        assert_eq!(not_ready.status, Status::NotPq);
        let after_config = assess_image_with_index("postgres:18", false, Some(&index));
        assert_eq!(after_config.status, Status::Info);
        assert!(after_config.note.contains("after configuration"));

        let build = assess_image_with_index("nginx:1.31.11", true, Some(&index));
        assert_eq!(build.status, Status::Info);
    }

    #[test]
    fn assesses_known_bases() {
        assert_eq!(
            assess_image("php:8.3-fpm-bookworm", false).status,
            Status::NotPq
        );
        assert_eq!(assess_image("php:8.3-fpm-trixie", false).status, Status::Pq);
        assert_eq!(assess_image("php:8.3-fpm", false).status, Status::Info);
        assert_eq!(
            assess_image("pgvector/pgvector:pg16", false).status,
            Status::NotPq
        );
        assert_eq!(assess_image("postgres:18", false).status, Status::Info);
        assert_eq!(assess_image("ubuntu:24.04", false).status, Status::NotPq);
        assert_eq!(assess_image("ubuntu:26.04", false).status, Status::Pq);
        assert_eq!(assess_image("node:22-bookworm", true).status, Status::Info);
        assert_eq!(
            php_pdo_driver("RUN docker-php-ext-install pdo pdo_pgsql"),
            Some("PostgreSQL (pdo_pgsql)")
        );
    }
}
