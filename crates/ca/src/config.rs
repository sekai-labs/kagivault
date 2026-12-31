//! Fail-closed configuration for `kagivault-ca`.

use core::net::SocketAddr;
use core::str::FromStr;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CaError;
use crate::policy::CertProfile;

/// Provisioner rule loaded from `KAGIVAULT_CA_PROVISIONER_CONFIG`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProvisionerRule {
    pub id: String,
    /// SHA-256 hex digest of the bearer token (lowercase 64 hex chars).
    pub token_sha256_hex: String,
    pub allowed_profiles: Vec<CertProfile>,
    /// Allowed DNS/IP/URI SANs (exact match or `*.domain` wildcard).
    pub allowed_sans: Vec<String>,
    /// Maximum leaf certificate TTL in seconds.
    pub max_ttl_secs: u64,
    /// Whether this provisioner may revoke certificates.
    #[serde(default)]
    pub can_revoke: bool,
}

/// Validated CA service configuration.
#[derive(Clone, Debug)]
pub struct CaConfig {
    pub bind_addr: SocketAddr,
    pub root_cert_path: PathBuf,
    pub intermediate_cert_path: PathBuf,
    pub intermediate_key_path: PathBuf,
    pub db_url: String,
    pub provisioners: Vec<ProvisionerRule>,
}

impl CaConfig {
    /// Loads and validates configuration from process environment variables.
    pub fn from_env() -> Result<Self, CaError> {
        Self::from_map(&std::env::vars().collect())
    }

    /// Loads and validates configuration from an explicit map.
    pub fn from_map(vars: &BTreeMap<String, String>) -> Result<Self, CaError> {
        let bind_raw = vars
            .get("KAGIVAULT_CA_BIND_ADDR")
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
            .unwrap_or("0.0.0.0:8443");
        let bind_addr =
            SocketAddr::from_str(bind_raw).map_err(|_| CaError::Config("invalid bind address"))?;

        let root_cert_path = required_path(vars, "KAGIVAULT_CA_ROOT_CERT_FILE")?;
        let intermediate_cert_path = required_path(vars, "KAGIVAULT_CA_INTERMEDIATE_CERT_FILE")?;
        let intermediate_key_path = required_path(vars, "KAGIVAULT_CA_INTERMEDIATE_KEY_FILE")?;
        ensure_owner_only_file(&intermediate_key_path)?;

        let db_url = vars
            .get("KAGIVAULT_CA_DB_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or(CaError::Config("KAGIVAULT_CA_DB_URL is required"))?;
        if !db_url.starts_with("sqlite://") {
            return Err(CaError::Config("KAGIVAULT_CA_DB_URL must use sqlite://"));
        }

        let prov_path = required_path(vars, "KAGIVAULT_CA_PROVISIONER_CONFIG")?;
        let prov_json = fs::read_to_string(&prov_path)
            .map_err(|_| CaError::Io("cannot read provisioner config"))?;
        let provisioners: Vec<ProvisionerRule> = serde_json::from_str(&prov_json)
            .map_err(|_| CaError::Config("invalid provisioner config JSON"))?;
        for rule in &provisioners {
            if rule.id.trim().is_empty()
                || rule.token_sha256_hex.len() != 64
                || !rule.token_sha256_hex.bytes().all(|b| b.is_ascii_hexdigit())
                || rule.max_ttl_secs == 0
            {
                return Err(CaError::Config("invalid provisioner rule"));
            }
        }

        Ok(Self {
            bind_addr,
            root_cert_path,
            intermediate_cert_path,
            intermediate_key_path,
            db_url,
            provisioners,
        })
    }
}

fn required_path(vars: &BTreeMap<String, String>, key: &'static str) -> Result<PathBuf, CaError> {
    vars.get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or(CaError::Config(key))
}

/// Ensures a private key file exists, is a regular file, and is not group/world-readable.
pub fn ensure_owner_only_file(path: &Path) -> Result<(), CaError> {
    let meta = fs::metadata(path).map_err(|_| CaError::Io("missing private key file"))?;
    if !meta.is_file() {
        return Err(CaError::Permission(
            "private key path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(CaError::Permission(
                "private key file must not be group or world accessible",
            ));
        }
    }
    Ok(())
}
