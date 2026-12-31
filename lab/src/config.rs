use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// The service's one configuration file. Unknown keys are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub metrics_listen: String,
    pub base_domain: String,
    pub public_cert: PathBuf,
    pub public_key: PathBuf,
    pub mldsa44_cert: PathBuf,
    pub mldsa44_key: PathBuf,
    pub mldsa65_cert: PathBuf,
    pub mldsa65_key: PathBuf,
    pub mldsa87_cert: PathBuf,
    pub mldsa87_key: PathBuf,
    pub mixed_cert: PathBuf,
    pub mixed_key: PathBuf,
    pub roots_dir: PathBuf,
    pub status_file: PathBuf,
    pub counters_file: PathBuf,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading configuration {}", path.display()))?;
        let cfg: Config = toml::from_str(&text)
            .with_context(|| format!("parsing configuration {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let listen: SocketAddr = self
            .listen
            .parse()
            .with_context(|| format!("listen is not an IP:port socket address: {}", self.listen))?;
        let _ = listen;
        let metrics: SocketAddr = self.metrics_listen.parse().with_context(|| {
            format!(
                "metrics_listen is not an IP:port socket address: {}",
                self.metrics_listen
            )
        })?;
        if !metrics.ip().is_loopback() {
            bail!("metrics_listen must be loopback only, got {}", metrics.ip());
        }
        let shared = crate::shared::shared();
        if self.base_domain != shared.base_domain {
            bail!(
                "base_domain {} does not match the shared hostname data ({})",
                self.base_domain,
                shared.base_domain
            );
        }
        for (label, cert, key) in self.cert_pairs() {
            if !cert.is_file() {
                bail!("missing certificate for {label}: {}", cert.display());
            }
            if !key.is_file() {
                bail!("missing private key for {label}: {}", key.display());
            }
        }
        if !self.roots_dir.is_dir() {
            bail!("roots_dir is not a directory: {}", self.roots_dir.display());
        }
        let has_root = std::fs::read_dir(&self.roots_dir)
            .with_context(|| format!("reading roots_dir {}", self.roots_dir.display()))?
            .filter_map(Result::ok)
            .any(|e| e.path().extension().is_some_and(|x| x == "pem"));
        if !has_root {
            bail!(
                "roots_dir holds no .pem root certificates: {}",
                self.roots_dir.display()
            );
        }
        for (label, path) in [
            ("status_file", &self.status_file),
            ("counters_file", &self.counters_file),
        ] {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if !parent.is_dir() {
                bail!(
                    "{label} parent directory does not exist: {}",
                    parent.display()
                );
            }
        }
        Ok(())
    }

    pub fn cert_pairs(&self) -> [(&'static str, &Path, &Path); 5] {
        [
            ("public", &self.public_cert, &self.public_key),
            ("mldsa44", &self.mldsa44_cert, &self.mldsa44_key),
            ("mldsa65", &self.mldsa65_cert, &self.mldsa65_key),
            ("mldsa87", &self.mldsa87_cert, &self.mldsa87_key),
            ("mixed", &self.mixed_cert, &self.mixed_key),
        ]
    }

    pub fn cert_pair(&self, name: &str) -> Option<(&Path, &Path)> {
        self.cert_pairs()
            .into_iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, c, k)| (c, k))
    }
}
