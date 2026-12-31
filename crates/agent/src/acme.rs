//! ACME DNS-01 issuance using one DNS provider (Cloudflare) and an
//! agent-local private key. Let's Encrypt staging is the default; production
//! must be explicitly enabled.

use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use sha2::{Digest, Sha256};

use crate::atomic::AgentError;
use crate::dns::DnsProvider;

/// Let's Encrypt staging directory URL.
pub const LE_STAGING_DIRECTORY: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Let's Encrypt production directory URL.
pub const LE_PRODUCTION_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Pebble default directory URL used by local tests.
pub const PEBBLE_DIRECTORY: &str = "https://localhost:14000/dir";

/// ACME issuance settings. Private keys never leave the agent.
#[derive(Clone, Debug)]
pub struct AcmeConfig {
    pub directory_url: String,
    pub contact_email: String,
    pub domains: Vec<String>,
    pub allow_production: bool,
    /// Optional wait after publishing DNS records before notifying the CA.
    pub dns_propagation_delay_secs: u64,
    /// Optional PEM root CA bundle for ACME directory TLS (e.g. Pebble test CA).
    pub ca_cert_path: Option<std::path::PathBuf>,
}

impl AcmeConfig {
    /// Validates configuration and refuses production Let's Encrypt unless
    /// explicitly allowed.
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.domains.is_empty()
            || self.domains.iter().any(|d| d.trim().is_empty())
            || self.directory_url.trim().is_empty()
            || !self.contact_email.contains('@')
        {
            return Err(AgentError::Config);
        }
        let directory = self.directory_url.trim_end_matches('/');
        if directory == LE_PRODUCTION_DIRECTORY.trim_end_matches('/') && !self.allow_production {
            return Err(AgentError::Forbidden);
        }
        Ok(())
    }
}

/// Public certificate metadata plus PEM and agent-local private key PEM.
#[derive(Clone, Debug)]
pub struct IssuedCertificate {
    pub cert_pem: String,
    pub key_pem: String,
    pub serial: String,
    pub fingerprint_sha256: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
}

fn parse_leaf(cert_pem: &str) -> Result<(String, String, String, i64, i64), AgentError> {
    use x509_parser::parse_x509_certificate;
    use x509_parser::pem::parse_x509_pem;
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).map_err(|_| AgentError::CertificateParse)?;
    let (_, cert) =
        parse_x509_certificate(&pem.contents).map_err(|_| AgentError::CertificateParse)?;
    let digest = Sha256::digest(&pem.contents);
    let fingerprint: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok((
        cert.raw_serial_as_string(),
        fingerprint,
        cert.issuer().to_string(),
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    ))
}

/// Runs a complete ACME DNS-01 order and returns certificate + private key PEM.
pub async fn issue_certificate(
    config: &AcmeConfig,
    dns: &dyn DnsProvider,
) -> Result<IssuedCertificate, AgentError> {
    config.validate()?;
    let mut records: Vec<(String, String)> = Vec::new();
    let result = issue_inner(config, dns, &mut records).await;
    for (fqdn, record_id) in records {
        let _ = dns.cleanup_txt(&record_id);
        let _ = fqdn;
    }
    result
}

async fn issue_inner(
    config: &AcmeConfig,
    dns: &dyn DnsProvider,
    records: &mut Vec<(String, String)>,
) -> Result<IssuedCertificate, AgentError> {
    let contact = format!("mailto:{}", config.contact_email.trim());
    let builder = if let Some(ca_path) = &config.ca_cert_path {
        Account::builder_with_root(ca_path).map_err(|_| AgentError::Acme)?
    } else {
        Account::builder().map_err(|_| AgentError::Acme)?
    };
    let (account, _credentials) = builder
        .create(
            &NewAccount {
                contact: &[contact.as_str()],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            config.directory_url.trim().to_owned(),
            None,
        )
        .await
        .map_err(|_| AgentError::Acme)?;

    let identifiers: Vec<Identifier> = config
        .domains
        .iter()
        .map(|d| Identifier::Dns(d.trim().trim_end_matches('.').to_owned()))
        .collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|_| AgentError::Acme)?;

    {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.map_err(|_| AgentError::Acme)?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                _ => return Err(AgentError::Acme),
            }
            let mut challenge = authz
                .challenge(ChallengeType::Dns01)
                .ok_or(AgentError::Acme)?;
            let identifier = challenge.identifier().to_string();
            let fqdn = format!("_acme-challenge.{identifier}");
            let value = challenge.key_authorization().dns_value();
            let record_id = dns.publish_txt(&fqdn, &value)?;
            records.push((fqdn, record_id));
            if config.dns_propagation_delay_secs > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(
                    config.dns_propagation_delay_secs,
                ))
                .await;
            }
            challenge.set_ready().await.map_err(|_| AgentError::Acme)?;
        }
    }

    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(|_| AgentError::Acme)?;
    if status != OrderStatus::Ready {
        return Err(AgentError::Acme);
    }
    let key_pem = order.finalize().await.map_err(|_| AgentError::Acme)?;
    let cert_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|_| AgentError::Acme)?;
    let (serial, fingerprint_sha256, issuer, not_before, not_after) = parse_leaf(&cert_pem)?;
    Ok(IssuedCertificate {
        cert_pem,
        key_pem,
        serial,
        fingerprint_sha256,
        issuer,
        not_before,
        not_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_is_refused_unless_explicitly_allowed() {
        let config = AcmeConfig {
            directory_url: LE_PRODUCTION_DIRECTORY.to_owned(),
            contact_email: "ops@example.com".to_owned(),
            domains: vec!["api.example.com".to_owned()],
            allow_production: false,
            dns_propagation_delay_secs: 0,
            ca_cert_path: None,
        };
        assert_eq!(config.validate(), Err(AgentError::Forbidden));
        let mut allowed = config.clone();
        allowed.allow_production = true;
        assert_eq!(allowed.validate(), Ok(()));
        let staging = AcmeConfig {
            directory_url: LE_STAGING_DIRECTORY.to_owned(),
            ..config
        };
        assert_eq!(staging.validate(), Ok(()));
    }
}
