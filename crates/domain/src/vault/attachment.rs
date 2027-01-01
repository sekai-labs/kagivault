//! Resumable encrypted attachment metadata and chunk sequence state.

use crate::error::DomainError;
use crate::ids::{AttachmentId, ItemId};
use crate::time::Timestamp;

/// Encrypted attachment metadata. Actual ciphertext chunks live in `BlobStore`
/// under `blob_key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    id: AttachmentId,
    item_id: ItemId,
    blob_key: String,
    total_bytes: u64,
    chunk_count: u64,
    received_chunks: u64,
    finalized: bool,
    created_at: Timestamp,
}

impl Attachment {
    pub fn start(
        id: AttachmentId,
        item_id: ItemId,
        blob_key: String,
        total_bytes: u64,
        chunk_count: u64,
        quota_limit_bytes: u64,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        // Every chunk is at most 64 KiB; bounding the declared chunk count by
        // the quota keeps the worst-case stored bytes within the quota.
        const MAX_CHUNK_BYTES: u64 = 64 * 1024;
        let max_chunks = quota_limit_bytes.div_ceil(MAX_CHUNK_BYTES);
        if chunk_count == 0
            || total_bytes == 0
            || total_bytes > quota_limit_bytes
            || chunk_count > max_chunks
            || blob_key.is_empty()
        {
            return Err(DomainError::InvalidPersistedState {
                entity: "attachment",
            });
        }
        Ok(Self {
            id,
            item_id,
            blob_key,
            total_bytes,
            chunk_count,
            received_chunks: 0,
            finalized: false,
            created_at: now,
        })
    }

    /// Rebuilds an attachment from persistence.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn restore(
        id: AttachmentId,
        item_id: ItemId,
        blob_key: String,
        total_bytes: u64,
        chunk_count: u64,
        received_chunks: u64,
        finalized: bool,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            item_id,
            blob_key,
            total_bytes,
            chunk_count,
            received_chunks,
            finalized,
            created_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> AttachmentId {
        self.id
    }

    #[must_use]
    pub const fn item_id(&self) -> ItemId {
        self.item_id
    }

    #[must_use]
    pub fn blob_key(&self) -> &str {
        &self.blob_key
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub const fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    #[must_use]
    pub const fn received_chunks(&self) -> u64 {
        self.received_chunks
    }

    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        self.finalized
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Accepts the next contiguous chunk (`sequence == received_chunks`).
    /// Finalizes automatically once the last chunk (`chunk_count - 1`) arrives.
    pub fn record_chunk(&mut self, sequence: u64, is_final: bool) -> Result<(), DomainError> {
        if self.finalized || sequence != self.received_chunks || sequence >= self.chunk_count {
            return Err(DomainError::InvalidTransition {
                entity: "attachment",
                from: "upload",
                action: "record chunk",
            });
        }
        let expected_final = sequence + 1 == self.chunk_count;
        if is_final != expected_final {
            return Err(DomainError::InvalidTransition {
                entity: "attachment",
                from: "upload",
                action: "record chunk final flag",
            });
        }
        self.received_chunks += 1;
        if is_final {
            self.finalized = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (AttachmentId, ItemId) {
        (
            AttachmentId::from_uuid(uuid::Uuid::from_u128(1)),
            ItemId::from_uuid(uuid::Uuid::from_u128(2)),
        )
    }

    #[test]
    fn rejects_zero_total_and_excessive_chunk_counts() {
        let (id, item) = ids();
        let now = Timestamp::from_secs(1);
        assert!(Attachment::start(id, item, "att/x".into(), 0, 1, 50 * 1024 * 1024, now).is_err());
        assert!(
            Attachment::start(id, item, "att/x".into(), 10, 100_000, 50 * 1024 * 1024, now)
                .is_err()
        );
        assert!(Attachment::start(id, item, "att/x".into(), 10, 2, 50 * 1024 * 1024, now).is_ok());
    }
}
