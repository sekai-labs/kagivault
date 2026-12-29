//! Organization-scoped membership invitation aggregate.

use crate::access::OrganizationRole;
use crate::error::DomainError;
use crate::identity::account::Email;
use crate::ids::{AccountId, OrgInvitationId, OrganizationId};
use crate::time::Timestamp;
use crate::value::SecretDigest;

/// Organization membership invitation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgInvitation {
    id: OrgInvitationId,
    organization_id: OrganizationId,
    email: Email,
    role: OrganizationRole,
    token_digest: SecretDigest,
    created_at: Timestamp,
    expires_at: Timestamp,
    accepted_at: Option<Timestamp>,
    accepted_by: Option<AccountId>,
    revoked_at: Option<Timestamp>,
}

impl OrgInvitation {
    /// Issues a new organization invitation.
    pub fn issue(
        id: OrgInvitationId,
        organization_id: OrganizationId,
        email: Email,
        role: OrganizationRole,
        token_digest: SecretDigest,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<Self, DomainError> {
        if expires_at <= now {
            return Err(DomainError::InvalidPersistedState {
                entity: "org invitation",
            });
        }
        Ok(Self {
            id,
            organization_id,
            email,
            role,
            token_digest,
            created_at: now,
            expires_at,
            accepted_at: None,
            accepted_by: None,
            revoked_at: None,
        })
    }

    /// Rebuilds an organization invitation from persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        id: OrgInvitationId,
        organization_id: OrganizationId,
        email: Email,
        role: OrganizationRole,
        token_digest: SecretDigest,
        created_at: Timestamp,
        expires_at: Timestamp,
        accepted_at: Option<Timestamp>,
        accepted_by: Option<AccountId>,
        revoked_at: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        if expires_at <= created_at || accepted_at.is_some() != accepted_by.is_some() {
            return Err(DomainError::InvalidPersistedState {
                entity: "org invitation",
            });
        }
        Ok(Self {
            id,
            organization_id,
            email,
            role,
            token_digest,
            created_at,
            expires_at,
            accepted_at,
            accepted_by,
            revoked_at,
        })
    }

    #[must_use]
    pub const fn id(&self) -> OrgInvitationId {
        self.id
    }

    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    #[must_use]
    pub fn email(&self) -> &Email {
        &self.email
    }

    #[must_use]
    pub const fn role(&self) -> OrganizationRole {
        self.role
    }

    #[must_use]
    pub const fn token_digest(&self) -> SecretDigest {
        self.token_digest
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    #[must_use]
    pub const fn accepted_at(&self) -> Option<Timestamp> {
        self.accepted_at
    }

    #[must_use]
    pub const fn accepted_by(&self) -> Option<AccountId> {
        self.accepted_by
    }

    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    /// Whether the invitation can be accepted at `now`.
    #[must_use]
    pub fn is_acceptable(&self, now: Timestamp) -> bool {
        self.accepted_at.is_none() && self.revoked_at.is_none() && now < self.expires_at
    }

    /// Accepts the invitation for `account_id`.
    pub fn accept(&mut self, account_id: AccountId, now: Timestamp) -> Result<(), DomainError> {
        if !self.is_acceptable(now) {
            return Err(DomainError::InvalidTransition {
                entity: "org invitation",
                from: "unavailable",
                action: "accept",
            });
        }
        self.accepted_at = Some(now);
        self.accepted_by = Some(account_id);
        Ok(())
    }

    /// Revokes the invitation.
    pub fn revoke(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.accepted_at.is_some() {
            return Err(DomainError::InvalidTransition {
                entity: "org invitation",
                from: "accepted",
                action: "revoke",
            });
        }
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
        Ok(())
    }
}
