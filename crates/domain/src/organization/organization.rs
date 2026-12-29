//! Organization aggregate and lifecycle.

use crate::error::DomainError;
use crate::identity::account::DisplayName;
use crate::ids::OrganizationId;
use crate::time::Timestamp;

/// Organization lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrganizationStatus {
    /// Active organization.
    Active,
    /// Suspended by operator/policy.
    Suspended,
    /// Deleted; terminal.
    Deleted,
}

impl OrganizationStatus {
    /// Stable storage/wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deleted => "deleted",
        }
    }
}

/// Organization aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organization {
    id: OrganizationId,
    name: DisplayName,
    status: OrganizationStatus,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl Organization {
    /// Creates an active organization.
    #[must_use]
    pub fn create(id: OrganizationId, name: DisplayName, now: Timestamp) -> Self {
        Self {
            id,
            name,
            status: OrganizationStatus::Active,
            created_at: now,
            updated_at: now,
        }
    }

    /// Rebuilds an organization from persistence.
    #[must_use]
    pub fn restore(
        id: OrganizationId,
        name: DisplayName,
        status: OrganizationStatus,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            name,
            status,
            created_at,
            updated_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> OrganizationId {
        self.id
    }

    #[must_use]
    pub fn name(&self) -> &DisplayName {
        &self.name
    }

    #[must_use]
    pub const fn status(&self) -> OrganizationStatus {
        self.status
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// Renames an active organization.
    pub fn rename(&mut self, name: DisplayName, now: Timestamp) -> Result<(), DomainError> {
        if self.status == OrganizationStatus::Deleted {
            return Err(DomainError::InvalidTransition {
                entity: "organization",
                from: self.status.as_str(),
                action: "rename",
            });
        }
        self.name = name;
        self.updated_at = now;
        Ok(())
    }

    /// Suspends an active organization.
    pub fn suspend(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.status != OrganizationStatus::Active {
            return Err(DomainError::InvalidTransition {
                entity: "organization",
                from: self.status.as_str(),
                action: "suspend",
            });
        }
        self.status = OrganizationStatus::Suspended;
        self.updated_at = now;
        Ok(())
    }

    /// Marks the organization deleted.
    pub fn delete(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.status == OrganizationStatus::Deleted {
            return Err(DomainError::InvalidTransition {
                entity: "organization",
                from: self.status.as_str(),
                action: "delete",
            });
        }
        self.status = OrganizationStatus::Deleted;
        self.updated_at = now;
        Ok(())
    }
}
