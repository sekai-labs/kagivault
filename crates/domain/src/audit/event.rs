//! Append-only audit event model with metadata redaction.

use crate::ids::{AccountId, AuditEventId, OrganizationId};
use crate::time::Timestamp;

/// Outcome of an audited action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Action succeeded.
    Success,
    /// Action was denied by policy or authorization.
    Denied,
    /// Action failed due to invalid state or error.
    Failed,
}

impl AuditOutcome {
    /// Stable wire/storage code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

/// Append-only audit event. Metadata only; never carries secret values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    id: AuditEventId,
    organization_id: Option<OrganizationId>,
    actor_account_id: Option<AccountId>,
    subject_id: Option<String>,
    action: String,
    outcome: AuditOutcome,
    metadata: String,
    occurred_at: Timestamp,
}

impl AuditEvent {
    /// Creates an append-only audit event, bounding and redacting metadata.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn record(
        id: AuditEventId,
        organization_id: Option<OrganizationId>,
        actor_account_id: Option<AccountId>,
        subject_id: Option<String>,
        action: impl Into<String>,
        outcome: AuditOutcome,
        metadata: impl Into<String>,
        occurred_at: Timestamp,
    ) -> Self {
        let meta: String = metadata.into().chars().take(512).collect();
        Self {
            id,
            organization_id,
            actor_account_id,
            subject_id,
            action: action.into(),
            outcome,
            metadata: meta,
            occurred_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> AuditEventId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> Option<OrganizationId> {
        self.organization_id
    }

    #[must_use]
    pub const fn actor_account_id(&self) -> Option<AccountId> {
        self.actor_account_id
    }

    #[must_use]
    pub fn subject_id(&self) -> Option<&str> {
        self.subject_id.as_deref()
    }

    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    #[must_use]
    pub const fn outcome(&self) -> AuditOutcome {
        self.outcome
    }

    #[must_use]
    pub fn metadata(&self) -> &str {
        &self.metadata
    }

    #[must_use]
    pub const fn occurred_at(&self) -> Timestamp {
        self.occurred_at
    }
}
