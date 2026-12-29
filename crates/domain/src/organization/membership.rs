//! Organization membership aggregate.

use crate::access::OrganizationRole;
use crate::error::DomainError;
use crate::ids::{AccountId, MembershipId, OrganizationId};
use crate::time::Timestamp;

/// Membership lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipStatus {
    /// Active member.
    Active,
    /// Suspended member.
    Suspended,
    /// Revoked / offboarded; terminal.
    Revoked,
}

impl MembershipStatus {
    /// Stable storage code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }
}

/// Organization membership binding an `AccountId` to an `OrganizationId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    id: MembershipId,
    organization_id: OrganizationId,
    account_id: AccountId,
    role: OrganizationRole,
    status: MembershipStatus,
    created_at: Timestamp,
    revoked_at: Option<Timestamp>,
}

impl Membership {
    /// Creates an active membership.
    #[must_use]
    pub fn enroll(
        id: MembershipId,
        organization_id: OrganizationId,
        account_id: AccountId,
        role: OrganizationRole,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            organization_id,
            account_id,
            role,
            status: MembershipStatus::Active,
            created_at: now,
            revoked_at: None,
        }
    }

    /// Rebuilds a membership from persistence.
    #[must_use]
    pub const fn restore(
        id: MembershipId,
        organization_id: OrganizationId,
        account_id: AccountId,
        role: OrganizationRole,
        status: MembershipStatus,
        created_at: Timestamp,
        revoked_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            organization_id,
            account_id,
            role,
            status,
            created_at,
            revoked_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> MembershipId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn role(&self) -> OrganizationRole {
        self.role
    }

    #[must_use]
    pub const fn status(&self) -> MembershipStatus {
        self.status
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    /// Changes the member's role if active.
    pub fn change_role(&mut self, role: OrganizationRole) -> Result<(), DomainError> {
        if self.status != MembershipStatus::Active {
            return Err(DomainError::InvalidTransition {
                entity: "membership",
                from: self.status.as_str(),
                action: "change role",
            });
        }
        self.role = role;
        Ok(())
    }

    /// Revokes the membership (idempotent).
    pub fn revoke(&mut self, now: Timestamp) {
        self.status = MembershipStatus::Revoked;
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}
