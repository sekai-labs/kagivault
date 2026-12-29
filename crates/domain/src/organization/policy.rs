//! Organization policy aggregate.

use crate::ids::{OrganizationId, PolicyId};
use crate::time::Timestamp;

/// Supported organization policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyKind {
    /// Require all active members to have a confirmed 2FA factor.
    RequireTwoFactor,
    /// Enforce maximum session idle/absolute TTL.
    SessionLifetime,
    /// Disable personal vault export for organization-managed items.
    DisablePersonalExport,
}

impl PolicyKind {
    /// Stable storage/wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequireTwoFactor => "require_two_factor",
            Self::SessionLifetime => "session_lifetime",
            Self::DisablePersonalExport => "disable_personal_export",
        }
    }
}

/// Organization policy configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgPolicy {
    id: PolicyId,
    organization_id: OrganizationId,
    kind: PolicyKind,
    enabled: bool,
    config_json: String,
    updated_at: Timestamp,
}

impl OrgPolicy {
    /// Creates or updates a policy.
    #[must_use]
    pub fn new(
        id: PolicyId,
        organization_id: OrganizationId,
        kind: PolicyKind,
        enabled: bool,
        config_json: impl Into<String>,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            organization_id,
            kind,
            enabled,
            config_json: config_json.into(),
            updated_at: now,
        }
    }

    #[must_use]
    pub const fn id(&self) -> PolicyId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub const fn kind(&self) -> PolicyKind {
        self.kind
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[must_use]
    pub fn config_json(&self) -> &str {
        &self.config_json
    }

    #[must_use]
    pub const fn updated_at(&self) -> Timestamp {
        self.updated_at
    }
}
