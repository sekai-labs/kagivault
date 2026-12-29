//! Organization collection aggregate with monotonic key versioning.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{CollectionId, OrganizationId};
use crate::time::Timestamp;

/// A shared collection owned by an organization. Decryption requires an
/// explicit `KeyGrant` for `current_key_version` (or the item's key version).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    id: CollectionId,
    organization_id: OrganizationId,
    encrypted_metadata: OpaqueRecord,
    current_key_version: u32,
    travel_safe: bool,
    created_at: Timestamp,
}

impl Collection {
    pub fn create(
        id: CollectionId,
        organization_id: OrganizationId,
        encrypted_metadata: OpaqueRecord,
        travel_safe: bool,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            organization_id,
            encrypted_metadata,
            current_key_version: 1,
            travel_safe,
            created_at,
        }
    }

    pub fn restore(
        id: CollectionId,
        organization_id: OrganizationId,
        encrypted_metadata: OpaqueRecord,
        current_key_version: u32,
        travel_safe: bool,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        if current_key_version == 0 {
            return Err(DomainError::InvalidPersistedState {
                entity: "collection",
            });
        }
        Ok(Self {
            id,
            organization_id,
            encrypted_metadata,
            current_key_version,
            travel_safe,
            created_at,
        })
    }

    #[must_use]
    pub const fn id(&self) -> CollectionId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub fn encrypted_metadata(&self) -> &OpaqueRecord {
        &self.encrypted_metadata
    }

    #[must_use]
    pub const fn current_key_version(&self) -> u32 {
        self.current_key_version
    }

    #[must_use]
    pub const fn is_travel_safe(&self) -> bool {
        self.travel_safe
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Advances the collection key version monotonically during rekey completion.
    pub fn advance_key_version(&mut self, next_version: u32) -> Result<(), DomainError> {
        if next_version <= self.current_key_version {
            return Err(DomainError::InvalidTransition {
                entity: "collection",
                from: "current key version",
                action: "advance key version",
            });
        }
        self.current_key_version = next_version;
        Ok(())
    }
}
