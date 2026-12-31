//! Client for `kagivault-ca`: local key/CSR generation, enrollment, and auto-renewal.

use std::fs;
use std::path::Path;

use rcgen::{CertificateParams, KeyPair};
use time::OffsetDateTime;

use crate::atomic::{AgentError, install_files};

/// Parameters for enrolling/renewing a certificate from `kagivault-ca`.
#[derive(Clone, Debug)]
pub struct CaEnrollConfig {
    pub ca_url: String,
    pub token: String,
    pub profile: String,
    pub sans: Vec<String>,
    pub ttl_secs: Option<u64>,
    pub cert_out: std::path::PathBuf,
    pub key_out: std::path::PathBuf,
    pub reload_cmd: Option<String>,
}

/// Checks whether the existing certificate on disk needs renewal (< 1/3 TTL remaining).
pub fn needs_renewal(cert_path: &Path, now_unix: i64) -> bool {
    let Ok(pem_str) = fs::read_to_string(cert_path) else {
        return true;
    };
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(pem_str.as_bytes()) else {
        return true;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&pem.contents) else {
        return true;
    };
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let total_ttl = (not_after - not_before).max(1);
    let remaining = not_after - now_unix;
    remaining <= total_ttl / 3
}

/// Generates a fresh local keypair + CSR, requests a signed cert from `kagivault-ca`,
/// and atomically installs the chain + key.
pub fn enroll_once(cfg: &CaEnrollConfig) -> Result<serde_json::Value, AgentError> {
    if cfg.sans.is_empty() {
        return Err(AgentError::Config);
    }
    let key = KeyPair::generate().map_err(|_| AgentError::Acme)?;
    let params = CertificateParams::new(cfg.sans.clone()).map_err(|_| AgentError::Config)?;
    let csr = params
        .serialize_request(&key)
        .map_err(|_| AgentError::Acme)?;
    let csr_pem = csr.pem().map_err(|_| AgentError::Acme)?;

    let url = format!("{}/v1/sign", cfg.ca_url.trim_end_matches('/'));
    let mut body = serde_json::json!({
        "csrPem": csr_pem,
        "profile": cfg.profile,
    });
    if let Some(ttl) = cfg.ttl_secs {
        body["ttlSecs"] = serde_json::json!(ttl);
    }

    let agent = ureq::Agent::new_with_defaults();
    let mut resp = agent
        .post(&url)
        .header("Authorization", format!("Bearer {}", cfg.token))
        .send_json(&body)
        .map_err(|_| AgentError::Io)?;
    let parsed: serde_json::Value = resp.body_mut().read_json().map_err(|_| AgentError::Acme)?;

    let chain_pem = parsed["chainPem"].as_str().ok_or(AgentError::Acme)?;
    let key_pem = key.serialize_pem();

    install_files(
        &cfg.cert_out,
        chain_pem.as_bytes(),
        &cfg.key_out,
        key_pem.as_bytes(),
        cfg.reload_cmd.as_deref(),
    )?;
    Ok(parsed)
}

/// Returns current UTC unix timestamp.
#[must_use]
pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::needs_renewal;
    use rcgen::{CertificateParams, KeyPair};
    use time::{Duration, OffsetDateTime};

    #[test]
    fn needs_renewal_respects_one_third_ttl_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("leaf.crt");
        let key = KeyPair::generate().unwrap();
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(vec!["svc.internal".to_owned()]).unwrap();
        params.not_before = now;
        params.not_after = now + Duration::seconds(300);
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();

        let now_ts = now.unix_timestamp();
        assert!(!needs_renewal(&cert_path, now_ts + 100)); // 200s left > 100s
        assert!(needs_renewal(&cert_path, now_ts + 205)); // 95s left <= 100s
    }
}
