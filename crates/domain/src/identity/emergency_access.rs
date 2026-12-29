//! Emergency access timing and approval state machine.
//!
//! Cryptographic key grant release is scheduled in Phase 5 with Vault; this
//! aggregate enforces the grantor/grantee invite, confirmation, wait-period,
//! approval, and revocation rules.

use crate::error::DomainError;
use crate::ids::{AccountId, EmergencyAccessId};
use crate::time::{Seconds, Timestamp};

/// State of an emergency access relationship.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmergencyAccessState {
    /// Grantor invited the grantee; awaiting confirmation.
    Invited,
    /// Grantee confirmed; idle until recovery is initiated.
    Confirmed,
    /// Grantee requested access; waiting for `release_at`.
    RecoveryInitiated {
        initiated_at: Timestamp,
        release_at: Timestamp,
    },
    /// Grantor approved early (or release completed).
    Approved { approved_at: Timestamp },
    /// Grantor rejected the recovery request.
    Rejected,
    /// Relationship revoked; terminal.
    Revoked,
}

impl EmergencyAccessState {
    /// Stable name for transition errors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invited => "invited",
            Self::Confirmed => "confirmed",
            Self::RecoveryInitiated { .. } => "recovery initiated",
            Self::Approved { .. } => "approved",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }
}

/// Emergency access relationship with server-enforced wait period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyAccessGrant {
    id: EmergencyAccessId,
    grantor_id: AccountId,
    grantee_id: AccountId,
    wait_period: Seconds,
    state: EmergencyAccessState,
    created_at: Timestamp,
}

impl EmergencyAccessGrant {
    /// Creates an emergency access invitation. Grantor and grantee must differ.
    pub fn invite(
        id: EmergencyAccessId,
        grantor_id: AccountId,
        grantee_id: AccountId,
        wait_period: Seconds,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if grantor_id == grantee_id || wait_period.is_zero() {
            return Err(DomainError::InvalidPersistedState {
                entity: "emergency access",
            });
        }
        Ok(Self {
            id,
            grantor_id,
            grantee_id,
            wait_period,
            state: EmergencyAccessState::Invited,
            created_at: now,
        })
    }

    /// Rebuilds an emergency access grant from persistence.
    pub fn restore(
        id: EmergencyAccessId,
        grantor_id: AccountId,
        grantee_id: AccountId,
        wait_period: Seconds,
        state: EmergencyAccessState,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        if grantor_id == grantee_id || wait_period.is_zero() {
            return Err(DomainError::InvalidPersistedState {
                entity: "emergency access",
            });
        }
        Ok(Self {
            id,
            grantor_id,
            grantee_id,
            wait_period,
            state,
            created_at,
        })
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> EmergencyAccessId {
        self.id
    }

    /// Account granting emergency access.
    #[must_use]
    pub const fn grantor_id(&self) -> AccountId {
        self.grantor_id
    }

    /// Designated emergency contact account.
    #[must_use]
    pub const fn grantee_id(&self) -> AccountId {
        self.grantee_id
    }

    /// Configured wait period before automatic release.
    #[must_use]
    pub const fn wait_period(&self) -> Seconds {
        self.wait_period
    }

    /// Current state.
    #[must_use]
    pub const fn state(&self) -> EmergencyAccessState {
        self.state
    }

    /// Creation time.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Grantee confirms the invitation.
    pub fn confirm(&mut self) -> Result<(), DomainError> {
        if self.state != EmergencyAccessState::Invited {
            return Err(self.transition("confirm"));
        }
        self.state = EmergencyAccessState::Confirmed;
        Ok(())
    }

    /// Grantee initiates emergency recovery, starting the wait timer.
    pub fn initiate_recovery(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if !matches!(
            self.state,
            EmergencyAccessState::Confirmed | EmergencyAccessState::Rejected
        ) {
            return Err(self.transition("initiate recovery"));
        }
        let release_at = now
            .checked_add(self.wait_period)
            .ok_or(DomainError::TimestampOverflow)?;
        self.state = EmergencyAccessState::RecoveryInitiated {
            initiated_at: now,
            release_at,
        };
        Ok(())
    }

    /// Grantor approves an initiated recovery immediately.
    pub fn approve(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if !matches!(self.state, EmergencyAccessState::RecoveryInitiated { .. }) {
            return Err(self.transition("approve"));
        }
        self.state = EmergencyAccessState::Approved { approved_at: now };
        Ok(())
    }

    /// Grantor rejects an initiated recovery.
    pub fn reject(&mut self) -> Result<(), DomainError> {
        if !matches!(self.state, EmergencyAccessState::RecoveryInitiated { .. }) {
            return Err(self.transition("reject"));
        }
        self.state = EmergencyAccessState::Rejected;
        Ok(())
    }

    /// Grantor revokes the emergency access relationship.
    pub fn revoke(&mut self) {
        self.state = EmergencyAccessState::Revoked;
    }

    /// Whether the wait period has elapsed or the grantor has approved.
    #[must_use]
    pub fn can_release(&self, now: Timestamp) -> bool {
        match self.state {
            EmergencyAccessState::Approved { .. } => true,
            EmergencyAccessState::RecoveryInitiated { release_at, .. } => now >= release_at,
            _ => false,
        }
    }

    fn transition(&self, action: &'static str) -> DomainError {
        DomainError::InvalidTransition {
            entity: "emergency access",
            from: self.state.as_str(),
            action,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn emergency_access_enforces_wait_period_and_approval() {
        let grantor = AccountId::from_uuid(Uuid::from_u128(1));
        let grantee = AccountId::from_uuid(Uuid::from_u128(2));
        let mut grant = EmergencyAccessGrant::invite(
            EmergencyAccessId::from_uuid(Uuid::nil()),
            grantor,
            grantee,
            Seconds::from_secs(3600),
            Timestamp::from_secs(100),
        )
        .unwrap();

        assert!(!grant.can_release(Timestamp::from_secs(10_000)));
        grant.confirm().unwrap();
        grant
            .initiate_recovery(Timestamp::from_secs(1_000))
            .unwrap();
        assert!(!grant.can_release(Timestamp::from_secs(4_599)));
        assert!(grant.can_release(Timestamp::from_secs(4_600)));

        grant.reject().unwrap();
        assert!(!grant.can_release(Timestamp::from_secs(10_000)));

        grant
            .initiate_recovery(Timestamp::from_secs(5_000))
            .unwrap();
        grant.approve(Timestamp::from_secs(5_010)).unwrap();
        assert!(grant.can_release(Timestamp::from_secs(5_010)));
    }
}
