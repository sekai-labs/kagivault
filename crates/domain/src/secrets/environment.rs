//! Deployment environment aggregate within a project.

use crate::identity::account::DisplayName;
use crate::ids::{EnvironmentId, ProjectId};
use crate::time::Timestamp;

/// A deployment environment (e.g. `dev`, `staging`, `prod`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    id: EnvironmentId,
    project_id: ProjectId,
    name: DisplayName,
    created_at: Timestamp,
}

impl Environment {
    #[must_use]
    pub const fn create(
        id: EnvironmentId,
        project_id: ProjectId,
        name: DisplayName,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            project_id,
            name,
            created_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> EnvironmentId {
        self.id
    }

    #[must_use]
    pub const fn project_id(&self) -> ProjectId {
        self.project_id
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
