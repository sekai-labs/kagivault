//! Session aggregate with idle and absolute expiry.

use crate::error::DomainError;
use crate::ids::{AccountId, DeviceId, SessionId};
use crate::time::{Seconds, Timestamp};
use crate::value::SecretDigest;

/// Session lifetime bounds. Idle must be positive and no larger than absolute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    idle: Seconds,
    absolute: Seconds,
}

impl SessionPolicy {
    /// Validates `0 < idle <= absolute`.
    pub fn new(idle: Seconds, absolute: Seconds) -> Result<Self, DomainError> {
        if idle.is_zero() || absolute.is_zero() || idle > absolute {
            return Err(DomainError::InvalidSessionPolicy);
        }
        Ok(Self { idle, absolute })
    }

    /// Idle lifetime.
    #[must_use]
    pub const fn idle(self) -> Seconds {
        self.idle
    }

    /// Absolute lifetime.
    #[must_use]
    pub const fn absolute(self) -> Seconds {
        self.absolute
    }
}

/// Session lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// OPAQUE finished; a required second factor is still outstanding.
    PendingSecondFactor,
    /// Fully authenticated.
    Active,
    /// Revoked; terminal.
    Revoked,
}

impl SessionState {
    /// Stable name used in transition errors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingSecondFactor => "pending second factor",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// An authenticated or pending session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    id: SessionId,
    account_id: AccountId,
    device_id: DeviceId,
    state: SessionState,
    issued_at: Timestamp,
    last_seen_at: Timestamp,
    idle_expires_at: Timestamp,
    absolute_expires_at: Timestamp,
    idle_ttl: Seconds,
    token_digest: Option<SecretDigest>,
    step_up_at: Option<Timestamp>,
    rotated_from: Option<SessionId>,
}

impl Session {
    /// Issues a session in `PendingSecondFactor`.
    pub fn issue(
        id: SessionId,
        account_id: AccountId,
        device_id: DeviceId,
        now: Timestamp,
        policy: SessionPolicy,
    ) -> Result<Self, DomainError> {
        let absolute_expires_at = now
            .checked_add(policy.absolute())
            .ok_or(DomainError::TimestampOverflow)?;
        let idle_expires_at = now
            .checked_add(policy.idle())
            .ok_or(DomainError::TimestampOverflow)?;
        Ok(Self {
            id,
            account_id,
            device_id,
            state: SessionState::PendingSecondFactor,
            issued_at: now,
            last_seen_at: now,
            idle_expires_at,
            absolute_expires_at,
            idle_ttl: policy.idle(),
            token_digest: None,
            step_up_at: None,
            rotated_from: None,
        })
    }

    /// Issues a session in `PendingSecondFactor` bound to a token digest.
    pub fn issue_with_token(
        id: SessionId,
        account_id: AccountId,
        device_id: DeviceId,
        token_digest: SecretDigest,
        now: Timestamp,
        policy: SessionPolicy,
    ) -> Result<Self, DomainError> {
        let mut session = Self::issue(id, account_id, device_id, now, policy)?;
        session.token_digest = Some(token_digest);
        Ok(session)
    }

    /// Rebuilds a session from stored fields and validates deadline ordering.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the nine stored session fields"
    )]
    pub fn restore(
        id: SessionId,
        account_id: AccountId,
        device_id: DeviceId,
        state: SessionState,
        issued_at: Timestamp,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
        absolute_expires_at: Timestamp,
        idle_ttl: Seconds,
    ) -> Result<Self, DomainError> {
        if idle_ttl.is_zero()
            || issued_at > last_seen_at
            || last_seen_at > idle_expires_at
            || idle_expires_at > absolute_expires_at
        {
            return Err(DomainError::InvalidPersistedState { entity: "session" });
        }
        Ok(Self {
            id,
            account_id,
            device_id,
            state,
            issued_at,
            last_seen_at,
            idle_expires_at,
            absolute_expires_at,
            idle_ttl,
            token_digest: None,
            step_up_at: None,
            rotated_from: None,
        })
    }

    /// Rebuilds a session from stored fields including token digest, step-up,
    /// and rotation link.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the twelve stored session fields"
    )]
    pub fn restore_full(
        id: SessionId,
        account_id: AccountId,
        device_id: DeviceId,
        state: SessionState,
        issued_at: Timestamp,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
        absolute_expires_at: Timestamp,
        idle_ttl: Seconds,
        token_digest: Option<SecretDigest>,
        step_up_at: Option<Timestamp>,
        rotated_from: Option<SessionId>,
    ) -> Result<Self, DomainError> {
        let mut session = Self::restore(
            id,
            account_id,
            device_id,
            state,
            issued_at,
            last_seen_at,
            idle_expires_at,
            absolute_expires_at,
            idle_ttl,
        )?;
        session.token_digest = token_digest;
        session.step_up_at = step_up_at;
        session.rotated_from = rotated_from;
        Ok(session)
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// Owning account.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Device that created the session.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Lifecycle state.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Issue time.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Last activity time.
    #[must_use]
    pub const fn last_seen_at(&self) -> Timestamp {
        self.last_seen_at
    }

    /// Current idle deadline.
    #[must_use]
    pub const fn idle_expires_at(&self) -> Timestamp {
        self.idle_expires_at
    }

    /// Hard deadline that activity never extends.
    #[must_use]
    pub const fn absolute_expires_at(&self) -> Timestamp {
        self.absolute_expires_at
    }

    /// Idle lifetime applied to activity.
    #[must_use]
    pub const fn idle_ttl(&self) -> Seconds {
        self.idle_ttl
    }

    /// SHA-256 digest of the session bearer/cookie token, if bound.
    #[must_use]
    pub const fn token_digest(&self) -> Option<SecretDigest> {
        self.token_digest
    }

    /// Timestamp of the last step-up re-authentication, if any.
    #[must_use]
    pub const fn step_up_at(&self) -> Option<Timestamp> {
        self.step_up_at
    }

    /// Prior session replaced when this session was rotated, if any.
    #[must_use]
    pub const fn rotated_from(&self) -> Option<SessionId> {
        self.rotated_from
    }

    /// Records a step-up re-authentication on an active, unexpired session.
    pub fn record_step_up(&mut self, now: Timestamp) -> Result<(), DomainError> {
        match self.state {
            SessionState::Revoked => return Err(DomainError::SessionRevoked),
            SessionState::PendingSecondFactor => return Err(DomainError::SessionNotActive),
            SessionState::Active => {}
        }
        if self.is_expired(now) {
            return Err(DomainError::SessionExpired);
        }
        self.step_up_at = Some(now);
        self.last_seen_at = now;
        self.extend_idle(now);
        Ok(())
    }

    /// Whether step-up re-authentication occurred within `max_age` at `now`.
    #[must_use]
    pub fn is_stepped_up(&self, now: Timestamp, max_age: Seconds) -> bool {
        let Some(step_up) = self.step_up_at else {
            return false;
        };
        if now < step_up {
            return false;
        }
        step_up
            .checked_add(max_age)
            .is_some_and(|deadline| now < deadline)
    }

    /// Rotates an active, unexpired session on privilege change, revoking `self`
    /// and returning a fresh active session bound to `new_digest`.
    pub fn rotate(
        &mut self,
        new_id: SessionId,
        new_digest: SecretDigest,
        now: Timestamp,
        policy: SessionPolicy,
    ) -> Result<Self, DomainError> {
        match self.state {
            SessionState::Revoked => return Err(DomainError::SessionRevoked),
            SessionState::PendingSecondFactor => return Err(DomainError::SessionNotActive),
            SessionState::Active => {}
        }
        if self.is_expired(now) {
            return Err(DomainError::SessionExpired);
        }
        let prev_step_up = self.step_up_at;
        let mut next = Self::issue_with_token(
            new_id,
            self.account_id,
            self.device_id,
            new_digest,
            now,
            policy,
        )?;
        next.state = SessionState::Active;
        next.step_up_at = prev_step_up;
        next.rotated_from = Some(self.id);
        self.revoke();
        Ok(next)
    }

    /// Whether a deadline has passed at `now`.
    ///
    /// Revocation is a separate state; callers must check both.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.idle_expires_at || now >= self.absolute_expires_at
    }

    /// Completes the second factor and activates the session.
    pub fn activate(&mut self, now: Timestamp) -> Result<(), DomainError> {
        match self.state {
            SessionState::Revoked => return Err(DomainError::SessionRevoked),
            SessionState::Active => return Err(self.transition("activate")),
            SessionState::PendingSecondFactor => {}
        }
        if self.is_expired(now) {
            return Err(DomainError::SessionExpired);
        }
        self.state = SessionState::Active;
        self.last_seen_at = now;
        self.extend_idle(now);
        Ok(())
    }

    /// Records activity and extends the idle deadline up to the absolute one.
    pub fn refresh(&mut self, now: Timestamp) -> Result<(), DomainError> {
        match self.state {
            SessionState::Revoked => return Err(DomainError::SessionRevoked),
            SessionState::PendingSecondFactor => return Err(DomainError::SessionNotActive),
            SessionState::Active => {}
        }
        if self.is_expired(now) {
            return Err(DomainError::SessionExpired);
        }
        self.last_seen_at = now;
        self.extend_idle(now);
        Ok(())
    }

    /// Revokes the session. Repeated revocation is a no-op.
    pub fn revoke(&mut self) {
        self.state = SessionState::Revoked;
    }

    fn extend_idle(&mut self, now: Timestamp) {
        let extended = now
            .checked_add(self.idle_ttl)
            .unwrap_or(self.absolute_expires_at);
        self.idle_expires_at = extended.min(self.absolute_expires_at);
    }

    fn transition(&self, action: &'static str) -> DomainError {
        DomainError::InvalidTransition {
            entity: "session",
            from: self.state.as_str(),
            action,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Session, SessionPolicy, SessionState};
    use crate::error::DomainError;
    use crate::ids::{AccountId, DeviceId, SessionId};
    use crate::time::{Seconds, Timestamp};
    use uuid::Uuid;

    fn policy() -> SessionPolicy {
        SessionPolicy::new(Seconds::from_secs(100), Seconds::from_secs(1_000)).unwrap()
    }

    fn session() -> Session {
        Session::issue(
            SessionId::from_uuid(Uuid::nil()),
            AccountId::from_uuid(Uuid::nil()),
            DeviceId::from_uuid(Uuid::nil()),
            Timestamp::from_secs(10),
            policy(),
        )
        .unwrap()
    }

    #[test]
    fn policy_requires_positive_ordered_bounds() {
        assert!(SessionPolicy::new(Seconds::ZERO, Seconds::from_secs(1)).is_err());
        assert!(SessionPolicy::new(Seconds::from_secs(1), Seconds::ZERO).is_err());
        assert!(SessionPolicy::new(Seconds::from_secs(2), Seconds::from_secs(1)).is_err());
        assert!(SessionPolicy::new(Seconds::from_secs(1), Seconds::from_secs(1)).is_ok());
    }

    #[test]
    fn issue_is_pending_and_bounded() {
        let session = session();
        assert_eq!(session.state(), SessionState::PendingSecondFactor);
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(110));
        assert_eq!(session.absolute_expires_at(), Timestamp::from_secs(1_010));
        assert!(!session.is_expired(Timestamp::from_secs(109)));
        assert!(session.is_expired(Timestamp::from_secs(110)));
    }

    #[test]
    fn activation_completes_second_factor() {
        let mut session = session();
        session.activate(Timestamp::from_secs(20)).unwrap();
        assert_eq!(session.state(), SessionState::Active);
        assert_eq!(session.last_seen_at(), Timestamp::from_secs(20));
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(120));
        assert_eq!(
            session.activate(Timestamp::from_secs(30)),
            Err(DomainError::InvalidTransition {
                entity: "session",
                from: "active",
                action: "activate"
            })
        );
    }

    #[test]
    fn pending_session_expires_before_activation() {
        let mut session = session();
        assert_eq!(
            session.activate(Timestamp::from_secs(110)),
            Err(DomainError::SessionExpired)
        );
        assert_eq!(
            session.refresh(Timestamp::from_secs(11)),
            Err(DomainError::SessionNotActive)
        );
    }

    #[test]
    fn refresh_extends_idle_but_never_absolute() {
        let policy =
            SessionPolicy::new(Seconds::from_secs(900), Seconds::from_secs(1_000)).unwrap();
        let mut session = Session::issue(
            SessionId::from_uuid(Uuid::nil()),
            AccountId::from_uuid(Uuid::nil()),
            DeviceId::from_uuid(Uuid::nil()),
            Timestamp::from_secs(0),
            policy,
        )
        .unwrap();
        session.activate(Timestamp::from_secs(10)).unwrap();
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(910));
        session.refresh(Timestamp::from_secs(800)).unwrap();
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(1_000));
        session.refresh(Timestamp::from_secs(950)).unwrap();
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(1_000));
        assert_eq!(
            session.refresh(Timestamp::from_secs(1_010)),
            Err(DomainError::SessionExpired)
        );
    }

    #[test]
    fn restore_validates_deadline_ordering() {
        let session = session();
        let restored = Session::restore(
            session.id(),
            session.account_id(),
            session.device_id(),
            session.state(),
            session.issued_at(),
            session.last_seen_at(),
            session.idle_expires_at(),
            session.absolute_expires_at(),
            Seconds::from_secs(100),
        )
        .unwrap();
        assert_eq!(restored, session);

        assert_eq!(
            Session::restore(
                session.id(),
                session.account_id(),
                session.device_id(),
                session.state(),
                session.issued_at(),
                session.last_seen_at(),
                session.absolute_expires_at(),
                session.idle_expires_at(),
                Seconds::from_secs(100),
            ),
            Err(DomainError::InvalidPersistedState { entity: "session" })
        );
        assert_eq!(
            Session::restore(
                session.id(),
                session.account_id(),
                session.device_id(),
                session.state(),
                session.issued_at(),
                session.last_seen_at(),
                session.idle_expires_at(),
                session.absolute_expires_at(),
                Seconds::ZERO,
            ),
            Err(DomainError::InvalidPersistedState { entity: "session" })
        );
    }

    #[test]
    fn revoked_session_rejects_all_activity() {
        let mut session = session();
        session.activate(Timestamp::from_secs(20)).unwrap();
        session.revoke();
        assert_eq!(session.state(), SessionState::Revoked);
        session.revoke();
        assert_eq!(
            session.refresh(Timestamp::from_secs(21)),
            Err(DomainError::SessionRevoked)
        );
        assert_eq!(
            session.activate(Timestamp::from_secs(21)),
            Err(DomainError::SessionRevoked)
        );
    }
}
