//! Infrastructure secrets project aggregate.

use crate::identity::account::DisplayName;
use crate::ids::{OrganizationId, ProjectId};
use crate::time::Timestamp;

/// A project owned by an organization that groups deployment environments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    id: ProjectId,
    organization_id: OrganizationId,
    name: DisplayName,
    created_at: Timestamp,
}

impl Project {
    #[must_use]
    pub const fn create(
        id: ProjectId,
        organization_id: OrganizationId,
        name: DisplayName,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            organization_id,
            name,
            created_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> ProjectId {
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
