//! Collection rekey state machine.
//!
//! Prevents old-key-version writes from racing with key rotation and blocks
//! completion if no remaining active member holds a key grant.

use crate::error::DomainError;
use crate::ids::{CollectionId, RekeyRequestId};
use crate::time::Timestamp;

/// State of a collection key rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyState {
    /// Rotation requested; old version still readable, new grants being distributed.
    Pending,
    /// Writes using `old_version` are rejected while final items re-encrypt.
    WriteFreeze,
    /// New version is active and distributed to remaining holders.
    Completed,
    /// Blocked because no active member remains to hold a grant.
    Blocked,
}

impl RekeyState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::WriteFreeze => "write_freeze",
            Self::Completed => "completed",
            Self::Blocked => "blocked",
        }
    }
}

/// Collection rekey request aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyRequest {
    id: RekeyRequestId,
    collection_id: CollectionId,
    old_version: u32,
    new_version: u32,
    state: RekeyState,
    created_at: Timestamp,
    completed_at: Option<Timestamp>,
}

impl RekeyRequest {
    pub fn start(
        id: RekeyRequestId,
        collection_id: CollectionId,
        old_version: u32,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        let new_version = old_version
            .checked_add(1)
            .ok_or(DomainError::InvalidPersistedState { entity: "rekey" })?;
        Ok(Self {
            id,
            collection_id,
            old_version,
            new_version,
            state: RekeyState::Pending,
            created_at: now,
            completed_at: None,
        })
    }

    /// Rebuilds a rekey request from persistence.
    #[must_use]
    pub const fn restore(
        id: RekeyRequestId,
        collection_id: CollectionId,
        old_version: u32,
        new_version: u32,
        state: RekeyState,
        created_at: Timestamp,
        completed_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            collection_id,
            old_version,
            new_version,
            state,
            created_at,
            completed_at,
        }
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn completed_at(&self) -> Option<Timestamp> {
        self.completed_at
    }

    #[must_use]
    pub const fn id(&self) -> RekeyRequestId {
        self.id
    }

    #[must_use]
    pub const fn collection_id(&self) -> CollectionId {
        self.collection_id
    }

    #[must_use]
    pub const fn old_version(&self) -> u32 {
        self.old_version
    }

    #[must_use]
    pub const fn new_version(&self) -> u32 {
        self.new_version
    }

    #[must_use]
    pub const fn state(&self) -> RekeyState {
        self.state
    }

    /// Returns `false` for `old_version` writes once `WriteFreeze` or `Completed` is reached.
    #[must_use]
    pub const fn allows_write_version(&self, key_version: u32) -> bool {
        match self.state {
            RekeyState::Pending | RekeyState::Blocked => key_version >= self.old_version,
            RekeyState::WriteFreeze | RekeyState::Completed => key_version >= self.new_version,
        }
    }

    /// Freezes writes on `old_version` before releasing `new_version`.
    pub fn freeze_old_writes(&mut self) -> Result<(), DomainError> {
        if self.state != RekeyState::Pending {
            return Err(DomainError::InvalidTransition {
                entity: "rekey",
                from: self.state.as_str(),
                action: "freeze old writes",
            });
        }
        self.state = RekeyState::WriteFreeze;
        Ok(())
    }

    /// Completes the rekey only if at least one active grant holder remains.
    pub fn complete(
        &mut self,
        remaining_grant_holders: usize,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        if !matches!(self.state, RekeyState::Pending | RekeyState::WriteFreeze) {
            return Err(DomainError::InvalidTransition {
                entity: "rekey",
                from: self.state.as_str(),
                action: "complete",
            });
        }
        if remaining_grant_holders == 0 {
            self.state = RekeyState::Blocked;
            return Err(DomainError::InvalidTransition {
                entity: "rekey",
                from: "no remaining holder",
                action: "complete",
            });
        }
        self.state = RekeyState::Completed;
        self.completed_at = Some(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn rekey_freezes_old_writes_and_blocks_without_holders() {
        let mut req = RekeyRequest::start(
            RekeyRequestId::from_uuid(Uuid::nil()),
            CollectionId::from_uuid(Uuid::nil()),
            1,
            Timestamp::from_secs(100),
        )
        .unwrap();
        assert!(req.allows_write_version(1));
        req.freeze_old_writes().unwrap();
        assert!(!req.allows_write_version(1));
        assert!(req.allows_write_version(2));

        assert!(req.complete(0, Timestamp::from_secs(200)).is_err());
        assert_eq!(req.state(), RekeyState::Blocked);
    }
}
