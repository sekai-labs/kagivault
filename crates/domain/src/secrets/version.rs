//! Immutable encrypted secret version.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{InfraSecretId, SecretVersionId};
use crate::time::Timestamp;

/// Immutable ciphertext + wrapped key for a single secret version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretVersion {
    id: SecretVersionId,
    secret_id: InfraSecretId,
    version: u32,
    envelope: OpaqueRecord,
    wrapped_version_key: OpaqueRecord,
    created_at: Timestamp,
}

impl SecretVersion {
    pub fn create(
        id: SecretVersionId,
        secret_id: InfraSecretId,
        version: u32,
        envelope: OpaqueRecord,
        wrapped_version_key: OpaqueRecord,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        if version == 0 {
            return Err(DomainError::InvalidPersistedState {
                entity: "secret version",
            });
        }
        Ok(Self {
            id,
            secret_id,
            version,
            envelope,
            wrapped_version_key,
            created_at,
        })
    }

    #[must_use]
    pub const fn id(&self) -> SecretVersionId {
        self.id
    }

    #[must_use]
    pub const fn secret_id(&self) -> InfraSecretId {
        self.secret_id
    }

    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    #[must_use]
    pub fn envelope(&self) -> &OpaqueRecord {
        &self.envelope
    }

    #[must_use]
    pub fn wrapped_version_key(&self) -> &OpaqueRecord {
        &self.wrapped_version_key
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }
}
