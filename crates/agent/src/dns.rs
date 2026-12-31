//! DNS-01 provider port with one implementation: Cloudflare API tokens.
//!
//! The API base is configurable so tests can point at a local Cloudflare-
//! compatible endpoint (used to drive Pebble's challenge DNS).

use crate::atomic::AgentError;

/// Publishes `_acme-challenge` TXT records for ACME DNS-01.
pub trait DnsProvider {
    fn publish_txt(&self, fqdn: &str, value: &str) -> Result<String, AgentError>;
    fn cleanup_txt(&self, record_id: &str) -> Result<(), AgentError>;
}

/// Cloudflare DNS API provider (token scoped to DNS edit).
#[derive(Clone)]
pub struct CloudflareDns {
    pub api_base: String,
    pub api_token: String,
    pub zone_id: String,
}

impl std::fmt::Debug for CloudflareDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareDns")
            .field("api_base", &self.api_base)
            .field("api_token", &"<redacted>")
            .field("zone_id", &self.zone_id)
            .finish()
    }
}

impl CloudflareDns {
    #[must_use]
    pub fn new(api_token: String, zone_id: String) -> Self {
        Self {
            api_base: "https://api.cloudflare.com/client/v4".to_owned(),
            api_token,
            zone_id,
        }
    }

    #[must_use]
    pub fn with_api_base(mut self, api_base: String) -> Self {
        self.api_base = api_base;
        self
    }

    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(core::time::Duration::from_secs(20)))
            .build()
            .into()
    }
}

impl DnsProvider for CloudflareDns {
    fn publish_txt(&self, fqdn: &str, value: &str) -> Result<String, AgentError> {
        let url = format!(
            "{}/zones/{}/dns_records",
            self.api_base.trim_end_matches('/'),
            self.zone_id
        );
        let body = serde_json::json!({
            "type": "TXT",
            "name": fqdn,
            "content": value,
            "ttl": 60,
        });
        let mut resp = Self::agent()
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.api_token))
            .send_json(&body)
            .map_err(|_| AgentError::DnsProvider)?;
        let json: serde_json::Value = resp
            .body_mut()
            .read_json()
            .map_err(|_| AgentError::DnsProvider)?;
        if json.get("success").and_then(serde_json::Value::as_bool) != Some(true) {
            return Err(AgentError::DnsProvider);
        }
        let id = json
            .pointer("/result/id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or(AgentError::DnsProvider)?;
        Ok(id)
    }

    fn cleanup_txt(&self, record_id: &str) -> Result<(), AgentError> {
        let url = format!(
            "{}/zones/{}/dns_records/{}",
            self.api_base.trim_end_matches('/'),
            self.zone_id,
            record_id
        );
        let mut resp = Self::agent()
            .delete(&url)
            .header("Authorization", format!("Bearer {}", self.api_token))
            .call()
            .map_err(|_| AgentError::DnsProvider)?;
        let json: serde_json::Value = resp
            .body_mut()
            .read_json()
            .map_err(|_| AgentError::DnsProvider)?;
        if json.get("success").and_then(serde_json::Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(AgentError::DnsProvider)
        }
    }
}
