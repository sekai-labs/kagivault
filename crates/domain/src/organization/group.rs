//! Organization group and group-membership aggregates.

use crate::identity::account::DisplayName;
use crate::ids::{AccountId, GroupId, OrganizationId};
use crate::time::Timestamp;

/// A named group within an organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    id: GroupId,
    organization_id: OrganizationId,
    name: DisplayName,
    created_at: Timestamp,
}

impl Group {
    /// Creates a group.
    #[must_use]
    pub fn create(
        id: GroupId,
        organization_id: OrganizationId,
        name: DisplayName,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            organization_id,
            name,
            created_at: now,
        }
    }

    #[must_use]
    pub const fn id(&self) -> GroupId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub fn name(&self) -> &DisplayName {
        &self.name
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }
}

/// Membership of an account in a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub group_id: GroupId,
    pub account_id: AccountId,
    pub added_at: Timestamp,
}
