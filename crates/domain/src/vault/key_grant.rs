//! Signed asymmetric key grant aggregate.
//!
//! Grants are produced and signed client-side; the server verifies the
//! signature and stores the grant, but cannot manufacture one.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{AccountId, CollectionId, KeyGrantId, OrganizationId};
use crate::time::Timestamp;

/// A cryptographic key grant giving `recipient_account_id` access to a
/// collection key version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyGrant {
    id: KeyGrantId,
    organization_id: OrganizationId,
    collection_id: CollectionId,
    recipient_account_id: AccountId,
    grantor_account_id: AccountId,
    key_version: u32,
    payload: OpaqueRecord,
    signature: [u8; 64],
    created_at: Timestamp,
    revoked_at: Option<Timestamp>,
}

impl KeyGrant {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        id: KeyGrantId,
        organization_id: OrganizationId,
        collection_id: CollectionId,
        recipient_account_id: AccountId,
        grantor_account_id: AccountId,
        key_version: u32,
        payload: OpaqueRecord,
        signature: [u8; 64],
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if key_version == 0 {
            return Err(DomainError::InvalidPersistedState {
                entity: "key grant",
            });
        }
        Ok(Self {
            id,
            organization_id,
            collection_id,
            recipient_account_id,
            grantor_account_id,
            key_version,
            payload,
            signature,
            created_at: now,
            revoked_at: None,
        })
    }

    /// Rebuilds a key grant from persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        id: KeyGrantId,
        organization_id: OrganizationId,
        collection_id: CollectionId,
        recipient_account_id: AccountId,
        grantor_account_id: AccountId,
        key_version: u32,
        payload: OpaqueRecord,
        signature: [u8; 64],
        created_at: Timestamp,
        revoked_at: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        if key_version == 0 {
            return Err(DomainError::InvalidPersistedState {
                entity: "key grant",
            });
        }
        Ok(Self {
            id,
            organization_id,
            collection_id,
            recipient_account_id,
            grantor_account_id,
            key_version,
            payload,
            signature,
            created_at,
            revoked_at,
        })
    }

    #[must_use]
    pub const fn id(&self) -> KeyGrantId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub const fn collection_id(&self) -> CollectionId {
        self.collection_id
    }

    #[must_use]
    pub const fn recipient_account_id(&self) -> AccountId {
        self.recipient_account_id
    }

    #[must_use]
    pub const fn grantor_account_id(&self) -> AccountId {
        self.grantor_account_id
    }

    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    #[must_use]
    pub fn payload(&self) -> &OpaqueRecord {
        &self.payload
    }

    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    pub fn revoke(&mut self, now: Timestamp) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}
