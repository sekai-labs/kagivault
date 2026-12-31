//! Certificate inventory aggregate (public certificate metadata only).
//!
//! Private keys never enter this aggregate or the server database.

use crate::error::DomainError;
use crate::ids::{CertificateId, OrganizationId};
use crate::time::Timestamp;

/// How a certificate entered the inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateSource {
    /// Issued through ACME by an agent.
    Acme,
    /// Imported public certificate.
    Imported,
}

impl CertificateSource {
    /// Stable storage code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acme => "acme",
            Self::Imported => "imported",
        }
    }

    /// Parses a storage code.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "acme" => Ok(Self::Acme),
            "imported" => Ok(Self::Imported),
            _ => Err(DomainError::InvalidPersistedState {
                entity: "certificate",
            }),
        }
    }
}

/// Expiry alert state for a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateExpiry {
    /// More than the alert threshold before expiry.
    Valid,
    /// Expires within the alert threshold.
    ExpiringSoon,
    /// Not after is in the past.
    Expired,
}

/// Stored public certificate inventory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    id: CertificateId,
    organization_id: OrganizationId,
    name: String,
    domains: Vec<String>,
    serial: String,
    fingerprint_sha256: String,
    issuer: String,
    pem: String,
    source: CertificateSource,
    not_before: Timestamp,
    not_after: Timestamp,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl Certificate {
    /// Creates a certificate inventory entry.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        id: CertificateId,
        organization_id: OrganizationId,
        name: impl Into<String>,
        domains: Vec<String>,
        serial: impl Into<String>,
        fingerprint_sha256: impl Into<String>,
        issuer: impl Into<String>,
        pem: impl Into<String>,
        source: CertificateSource,
        not_before: Timestamp,
        not_after: Timestamp,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        let name = name.into();
        let domains: Vec<String> = domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let fp = fingerprint_sha256.into();
        let fingerprint_sha256 = fp.trim().to_ascii_lowercase();
        if name.trim().is_empty()
            || domains.is_empty()
            || not_after <= not_before
            || fingerprint_sha256.len() != 64
            || !fingerprint_sha256.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(DomainError::InvalidPersistedState {
                entity: "certificate",
            });
        }
        Ok(Self {
            id,
            organization_id,
            name: name.trim().to_owned(),
            domains,
            serial: serial.into(),
            fingerprint_sha256,
            issuer: issuer.into(),
            pem: pem.into(),
            source,
            not_before,
            not_after,
            created_at: now,
            updated_at: now,
        })
    }

    /// Rebuilds a certificate from persistence.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn restore(
        id: CertificateId,
        organization_id: OrganizationId,
        name: String,
        domains: Vec<String>,
        serial: String,
        fingerprint_sha256: String,
        issuer: String,
        pem: String,
        source: CertificateSource,
        not_before: Timestamp,
        not_after: Timestamp,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            organization_id,
            name,
            domains,
            serial,
            fingerprint_sha256,
            issuer,
            pem,
            source,
            not_before,
            not_after,
            created_at,
            updated_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> CertificateId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    #[must_use]
    pub fn serial(&self) -> &str {
        &self.serial
    }

    #[must_use]
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    #[must_use]
    pub const fn source(&self) -> CertificateSource {
        self.source
    }

    #[must_use]
    pub const fn not_before(&self) -> Timestamp {
        self.not_before
    }

    #[must_use]
    pub const fn not_after(&self) -> Timestamp {
        self.not_after
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// Seconds until expiry (negative when already expired).
    #[must_use]
    pub const fn seconds_until_expiry(&self, now: Timestamp) -> i64 {
        self.not_after.as_secs() - now.as_secs()
    }

    /// Classifies expiry against `alert_threshold_secs`.
    #[must_use]
    pub const fn expiry_status(
        &self,
        now: Timestamp,
        alert_threshold_secs: i64,
    ) -> CertificateExpiry {
        let remaining = self.seconds_until_expiry(now);
        if remaining <= 0 {
            CertificateExpiry::Expired
        } else if remaining <= alert_threshold_secs {
            CertificateExpiry::ExpiringSoon
        } else {
            CertificateExpiry::Valid
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::OrganizationId;
    use uuid::Uuid;

    fn cert(not_after: i64) -> Certificate {
        Certificate::create(
            CertificateId::from_uuid(Uuid::nil()),
            OrganizationId::from_uuid(Uuid::nil()),
            "api",
            vec!["API.Example.COM".to_owned()],
            "01",
            "aa".repeat(32),
            "issuer",
            "-----BEGIN CERTIFICATE-----\n...",
            CertificateSource::Acme,
            Timestamp::from_secs(100),
            Timestamp::from_secs(not_after),
            Timestamp::from_secs(100),
        )
        .unwrap()
    }

    #[test]
    fn expiry_states_and_domain_normalization() {
        let c = cert(2_000);
        assert_eq!(c.domains(), &["api.example.com"]);
        assert_eq!(
            c.expiry_status(Timestamp::from_secs(1_000), 300),
            CertificateExpiry::Valid
        );
        assert_eq!(
            c.expiry_status(Timestamp::from_secs(1_800), 300),
            CertificateExpiry::ExpiringSoon
        );
        assert_eq!(
            c.expiry_status(Timestamp::from_secs(2_000), 300),
            CertificateExpiry::Expired
        );
    }
}
