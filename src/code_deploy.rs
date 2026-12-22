//! Deployment runtime image inference for `pq-doctor code`.
//!
//! Source scans cannot execute a container, but a Dockerfile's `FROM` lines
//! and a Compose file's service images say which runtime stack will run. This
//! module reads those declarations and marks only what the image tag itself
//! supports (always as inferred evidence: verify the built image with
//! `pq-doctor image` or `pq-doctor scan`).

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
        let note = match channel_version(&tag) {
            Some((major, Some(minor))) if major >= 24 || (major == 22 && minor >= 20) => {
                format!(
                    "Node {major}.{minor} bundles OpenSSL 3.5+ (ML-KEM capable); verify with pq-doctor image/scan ({image})"
                )
            }
            Some((major, Some(minor))) => format!(
                "Node {major}.{minor} may bundle OpenSSL before 3.5 (Node 22.20+ or 24+ needed for ML-KEM) ({image})"
            ),
            _ => format!(
                "Node image {image} bundles its own OpenSSL; exact patch decides (Node 22.20+ / 24+ have OpenSSL 3.5+); pin an exact version or digest ({image})"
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
                "Redis image {image}: TLS depends on redis-server config; config/database.php has no TLS scheme by default — use TLS in production and probe it"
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
