//! Infrastructure secret pointer aggregate with rollback support.

use crate::error::DomainError;
use crate::identity::account::DisplayName;
use crate::ids::{EnvironmentId, InfraSecretId};
use crate::time::Timestamp;

/// Named secret within an environment. Points to the active `current_version`
/// and supports O(1) pointer rollback to any prior immutable version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfraSecret {
    id: InfraSecretId,
    environment_id: EnvironmentId,
    name: DisplayName,
    current_version: u32,
    latest_version: u32,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl InfraSecret {
    #[must_use]
    pub const fn create(
        id: InfraSecretId,
        environment_id: EnvironmentId,
        name: DisplayName,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            environment_id,
            name,
            current_version: 1,
            latest_version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    /// Rebuilds an infrastructure secret from persistence.
    #[must_use]
    pub const fn restore(
        id: InfraSecretId,
        environment_id: EnvironmentId,
        name: DisplayName,
        current_version: u32,
        latest_version: u32,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            environment_id,
            name,
            current_version,
            latest_version,
            created_at,
            updated_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> InfraSecretId {
        self.id
    }

    #[must_use]
    pub const fn environment_id(&self) -> EnvironmentId {
        self.environment_id
    }

    #[must_use]
    pub fn name(&self) -> &DisplayName {
        &self.name
    }

    #[must_use]
    pub const fn current_version(&self) -> u32 {
        self.current_version
    }

    #[must_use]
    pub const fn latest_version(&self) -> u32 {
        self.latest_version
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// Advances `latest_version` and points `current_version` to it.
    pub fn publish_next_version(&mut self, now: Timestamp) -> Result<u32, DomainError> {
        let next = self
            .latest_version
            .checked_add(1)
            .ok_or(DomainError::InvalidPersistedState { entity: "secret" })?;
        self.latest_version = next;
        self.current_version = next;
        self.updated_at = now;
        Ok(next)
    }

    /// Rolls `current_version` back to an existing version `1..=latest_version`.
    pub fn rollback_to(&mut self, target_version: u32, now: Timestamp) -> Result<(), DomainError> {
        if target_version == 0 || target_version > self.latest_version {
            return Err(DomainError::InvalidTransition {
                entity: "secret",
                from: "current",
                action: "rollback",
            });
        }
        self.current_version = target_version;
        self.updated_at = now;
        Ok(())
    }
}
