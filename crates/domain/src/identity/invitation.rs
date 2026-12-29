//! Registration invitation aggregate (Identity-owned entry).

use crate::error::DomainError;
use crate::identity::account::Email;
use crate::ids::{AccountId, InvitationId};
use crate::time::Timestamp;
use crate::value::SecretDigest;

/// An invitation token record for invite-only registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    id: InvitationId,
    email: Email,
    token_digest: SecretDigest,
    created_at: Timestamp,
    expires_at: Timestamp,
    accepted_at: Option<Timestamp>,
    accepted_by: Option<AccountId>,
    revoked_at: Option<Timestamp>,
}

impl Invitation {
    /// Creates a new pending invitation.
    pub fn issue(
        id: InvitationId,
        email: Email,
        token_digest: SecretDigest,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<Self, DomainError> {
        if expires_at <= now {
            return Err(DomainError::InvalidPersistedState {
                entity: "invitation",
            });
        }
        Ok(Self {
            id,
            email,
            token_digest,
            created_at: now,
            expires_at,
            accepted_at: None,
            accepted_by: None,
            revoked_at: None,
        })
    }

    /// Rebuilds an invitation from persistence.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the eight stored invitation fields"
    )]
    pub fn restore(
        id: InvitationId,
        email: Email,
        token_digest: SecretDigest,
        created_at: Timestamp,
        expires_at: Timestamp,
        accepted_at: Option<Timestamp>,
        accepted_by: Option<AccountId>,
        revoked_at: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        if expires_at <= created_at || accepted_at.is_some() != accepted_by.is_some() {
            return Err(DomainError::InvalidPersistedState {
                entity: "invitation",
            });
        }
        Ok(Self {
            id,
            email,
            token_digest,
            created_at,
            expires_at,
            accepted_at,
            accepted_by,
            revoked_at,
        })
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> InvitationId {
        self.id
    }

    /// Invited email address.
    #[must_use]
    pub fn email(&self) -> &Email {
        &self.email
    }

    /// SHA-256 digest of the invitation token.
    #[must_use]
    pub const fn token_digest(&self) -> SecretDigest {
        self.token_digest
    }

    /// Creation time.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Expiry time.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Acceptance time, if consumed.
    #[must_use]
    pub const fn accepted_at(&self) -> Option<Timestamp> {
        self.accepted_at
    }

    /// Account that consumed the invitation, if consumed.
    #[must_use]
    pub const fn accepted_by(&self) -> Option<AccountId> {
        self.accepted_by
    }

    /// Revocation time, if revoked.
    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    /// Whether the invitation can be accepted at `now`.
    #[must_use]
    pub fn is_acceptable(&self, now: Timestamp) -> bool {
        self.accepted_at.is_none() && self.revoked_at.is_none() && now < self.expires_at
    }

    /// Consumes the invitation for `account_id`.
    pub fn accept(&mut self, account_id: AccountId, now: Timestamp) -> Result<(), DomainError> {
        if !self.is_acceptable(now) {
            return Err(DomainError::InvalidTransition {
                entity: "invitation",
                from: "unavailable",
                action: "accept",
            });
        }
        self.accepted_at = Some(now);
        self.accepted_by = Some(account_id);
        Ok(())
    }

    /// Revokes the invitation if not already accepted.
    pub fn revoke(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.accepted_at.is_some() {
            return Err(DomainError::InvalidTransition {
                entity: "invitation",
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

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn invitation_accepts_once_and_respects_expiry() {
        let mut inv = Invitation::issue(
            InvitationId::from_uuid(Uuid::nil()),
            Email::parse("user@example.com").unwrap(),
            SecretDigest::from_bytes([0x11; 32]),
            Timestamp::from_secs(100),
            Timestamp::from_secs(200),
        )
        .unwrap();
        assert!(!inv.is_acceptable(Timestamp::from_secs(200)));
        assert!(inv.is_acceptable(Timestamp::from_secs(150)));
        inv.accept(AccountId::from_uuid(Uuid::nil()), Timestamp::from_secs(150))
            .unwrap();
        assert!(!inv.is_acceptable(Timestamp::from_secs(151)));
        assert!(inv.revoke(Timestamp::from_secs(152)).is_err());
    }
}
