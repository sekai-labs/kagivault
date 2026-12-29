//! Encrypted vault item aggregate with optimistic revisioning and lifecycle.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{CollectionId, ItemId, VaultId};
use crate::time::Timestamp;

/// Containing scope for an item (either a personal vault or an org collection).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItemScope {
    Personal(VaultId),
    Collection(CollectionId),
}

/// Item lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemState {
    Active,
    Trashed,
    Archived,
    /// Tombstoned; ciphertext is dropped and sync clients remove their local copy.
    Purged,
}

impl ItemState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Trashed => "trashed",
            Self::Archived => "archived",
            Self::Purged => "purged",
        }
    }
}

/// An encrypted vault item. The server never inspects item plaintext; it checks
/// optimistic revisioning and key-version currency only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultItem {
    id: ItemId,
    scope: ItemScope,
    envelope: OpaqueRecord,
    wrapped_item_key: OpaqueRecord,
    key_version: u32,
    revision: u64,
    state: ItemState,
    updated_at: Timestamp,
}

impl VaultItem {
    #[must_use]
    pub const fn create(
        id: ItemId,
        scope: ItemScope,
        envelope: OpaqueRecord,
        wrapped_item_key: OpaqueRecord,
        key_version: u32,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            scope,
            envelope,
            wrapped_item_key,
            key_version,
            revision: 1,
            state: ItemState::Active,
            updated_at: now,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        id: ItemId,
        scope: ItemScope,
        envelope: OpaqueRecord,
        wrapped_item_key: OpaqueRecord,
        key_version: u32,
        revision: u64,
        state: ItemState,
        updated_at: Timestamp,
    ) -> Result<Self, DomainError> {
        if revision == 0 || key_version == 0 {
            return Err(DomainError::InvalidPersistedState { entity: "item" });
        }
        Ok(Self {
            id,
            scope,
            envelope,
            wrapped_item_key,
            key_version,
            revision,
            state,
            updated_at,
        })
    }

    #[must_use]
    pub const fn id(&self) -> ItemId {
        self.id
    }

    #[must_use]
    pub const fn scope(&self) -> ItemScope {
        self.scope
    }

    #[must_use]
    pub fn envelope(&self) -> &OpaqueRecord {
        &self.envelope
    }

    #[must_use]
    pub fn wrapped_item_key(&self) -> &OpaqueRecord {
        &self.wrapped_item_key
    }

    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[must_use]
    pub const fn state(&self) -> ItemState {
        self.state
    }

    #[must_use]
    pub const fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// Replaces ciphertext and wrapped key if `expected_revision` matches and
    /// the item is not purged.
    pub fn update_ciphertext(
        &mut self,
        expected_revision: u64,
        envelope: OpaqueRecord,
        wrapped_item_key: OpaqueRecord,
        key_version: u32,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        if self.state == ItemState::Purged || self.revision != expected_revision {
            return Err(DomainError::InvalidTransition {
                entity: "item",
                from: self.state.as_str(),
                action: "update",
            });
        }
        self.envelope = envelope;
        self.wrapped_item_key = wrapped_item_key;
        self.key_version = key_version;
        self.revision = self.revision.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }

    pub fn trash(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if !matches!(self.state, ItemState::Active | ItemState::Archived) {
            return Err(DomainError::InvalidTransition {
                entity: "item",
                from: self.state.as_str(),
                action: "trash",
            });
        }
        self.state = ItemState::Trashed;
        self.revision = self.revision.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }

    pub fn archive(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.state != ItemState::Active {
            return Err(DomainError::InvalidTransition {
                entity: "item",
                from: self.state.as_str(),
                action: "archive",
            });
        }
        self.state = ItemState::Archived;
        self.revision = self.revision.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }

    pub fn restore_active(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if !matches!(self.state, ItemState::Trashed | ItemState::Archived) {
            return Err(DomainError::InvalidTransition {
                entity: "item",
                from: self.state.as_str(),
                action: "restore",
            });
        }
        self.state = ItemState::Active;
        self.revision = self.revision.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }

    pub fn purge(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.state == ItemState::Purged {
            return Err(DomainError::InvalidTransition {
                entity: "item",
                from: self.state.as_str(),
                action: "purge",
            });
        }
        self.state = ItemState::Purged;
        self.revision = self.revision.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }
}
