//! Cursor-based sync of encrypted records.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::Envelope;

/// Opaque monotonic sync cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cursor(u64);

impl Cursor {
    /// Builds a cursor from its numeric position.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Returns the numeric position.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Requests changes after a cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncRequest {
    /// Last cursor the client processed; absent starts from the beginning.
    pub cursor: Option<Cursor>,
    /// Maximum records to return.
    pub limit: Option<u16>,
}

/// An encrypted item version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemRecord {
    /// Item identifier.
    pub item_id: Uuid,
    /// Monotonic item revision.
    pub revision: u64,
    /// Version of the key wrapping this envelope.
    pub key_version: u32,
    /// Encrypted item content.
    pub envelope: Envelope,
    /// Item key wrapped under the containing vault or collection key.
    pub wrapped_item_key: Envelope,
}

/// A personal vault record with its wrapped vault key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultRecord {
    /// Vault identifier.
    pub vault_id: Uuid,
    /// Version of the wrapped vault key.
    pub key_version: u32,
    /// Vault key wrapped under the account key.
    pub wrapped_vault_key: Envelope,
    /// Whether this vault may be synced while Travel Mode is enabled.
    pub travel_safe: bool,
}

/// Encrypted collection metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionRecord {
    /// Collection identifier.
    pub collection_id: Uuid,
    /// Current collection key version.
    pub key_version: u32,
    /// Encrypted collection metadata.
    pub envelope: Envelope,
}

/// A deleted entity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tombstone {
    /// Deleted entity identifier.
    pub entity_id: Uuid,
    /// Revision that records the deletion.
    pub revision: u64,
}

/// One page of changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncResponse {
    /// Personal vaults visible to the principal.
    pub vaults: Vec<VaultRecord>,
    /// Changed items.
    pub items: Vec<ItemRecord>,
    /// Changed collections.
    pub collections: Vec<CollectionRecord>,
    /// Deletions.
    pub tombstones: Vec<Tombstone>,
    /// Cursor for the next request.
    pub next_cursor: Cursor,
    /// Whether more changes are available.
    pub has_more: bool,
}
