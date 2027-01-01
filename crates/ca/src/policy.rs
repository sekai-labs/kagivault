//! Certificate profile definitions and CSR policy validation.

use rcgen::ExtendedKeyUsagePurpose;
use serde::{Deserialize, Serialize};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer as _, X509CertificationRequest};

use crate::config::ProvisionerRule;
use crate::error::CaError;

/// Supported certificate profiles across platforms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertProfile {
    /// Web / Reverse Proxy / API Gateway TLS server certificate.
    TlsServer,
    /// Microservice / Kubernetes / Service Mesh mutual TLS workload certificate.
    MtlsWorkload,
    /// Database or Message Broker client authentication certificate.
    DbClient,
    /// End-user / VPN / 802.1X client authentication certificate.
    ClientAuth,
    /// CI/CD binary or artifact code-signing certificate.
    CodeSigning,
}

impl CertProfile {
    /// Returns the required X.509 Extended Key Usage purposes for this profile.
    #[must_use]
    pub fn extended_key_usages(self) -> Vec<ExtendedKeyUsagePurpose> {
        match self {
            Self::TlsServer => vec![ExtendedKeyUsagePurpose::ServerAuth],
            Self::MtlsWorkload => vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            Self::DbClient | Self::ClientAuth => vec![ExtendedKeyUsagePurpose::ClientAuth],
            Self::CodeSigning => vec![ExtendedKeyUsagePurpose::CodeSigning],
        }
    }

    /// Stable storage/API identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TlsServer => "tls_server",
            Self::MtlsWorkload => "mtls_workload",
            Self::DbClient => "db_client",
            Self::ClientAuth => "client_auth",
            Self::CodeSigning => "code_signing",
        }
    }
}

/// Extracts and validates SANs from a PEM CSR against a provisioner rule.
pub fn validate_csr_against_policy(
    csr_pem: &str,
    profile: CertProfile,
    requested_ttl_secs: Option<u64>,
    rule: &ProvisionerRule,
) -> Result<(Vec<String>, u64), CaError> {
    if !rule.allowed_profiles.contains(&profile) {
        return Err(CaError::Policy("profile not permitted for provisioner"));
    }
    let (_, pem) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes())
        .map_err(|_| CaError::Policy("invalid CSR PEM"))?;
    let (_, csr) = X509CertificationRequest::from_der(&pem.contents)
        .map_err(|_| CaError::Policy("invalid CSR DER"))?;
    csr.verify_signature()
        .map_err(|_| CaError::Policy("invalid CSR signature"))?;

    let mut sans = Vec::new();
    for ext in csr.requested_extensions().into_iter().flatten() {
        if let ParsedExtension::SubjectAlternativeName(san_ext) = ext {
            for name in &san_ext.general_names {
                match name {
                    GeneralName::DNSName(dns) => sans.push((*dns).to_ascii_lowercase()),
                    GeneralName::URI(uri) => sans.push((*uri).to_owned()),
                    GeneralName::RFC822Name(email) => sans.push((*email).to_ascii_lowercase()),
                    GeneralName::IPAddress(ip) => {
                        if let Ok(addr) = <[u8; 4]>::try_from(*ip) {
                            sans.push(std::net::Ipv4Addr::from(addr).to_string());
                        } else if let Ok(addr) = <[u8; 16]>::try_from(*ip) {
                            sans.push(std::net::Ipv6Addr::from(addr).to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if sans.is_empty() && profile != CertProfile::CodeSigning {
        return Err(CaError::Policy("CSR must include at least one SAN"));
    }
    for san in &sans {
        if !san_allowed(san, &rule.allowed_sans) {
            return Err(CaError::Policy("requested SAN is not permitted"));
        }
    }

    let ttl = requested_ttl_secs
        .unwrap_or(rule.max_ttl_secs)
        .min(rule.max_ttl_secs);
    if ttl == 0 {
        return Err(CaError::Policy("TTL must be positive"));
    }
    Ok((sans, ttl))
}

fn san_allowed(requested: &str, allowed: &[String]) -> bool {
    let req = requested.to_ascii_lowercase();
    allowed.iter().any(|pattern| {
        let pat = pattern.to_ascii_lowercase();
        if pat == "*" || pat == req {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if let Some(label) = req.strip_suffix(&format!(".{suffix}")) {
                return !label.is_empty() && !label.contains('.');
            }
            return false;
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::san_allowed;

    #[test]
    fn wildcard_matches_one_label_only() {
        let allowed = vec!["*.example.com".to_owned()];
        assert!(san_allowed("a.example.com", &allowed));
        assert!(!san_allowed("a.b.example.com", &allowed));
        assert!(!san_allowed("example.com", &allowed));
    }
}
