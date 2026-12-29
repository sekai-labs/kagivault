//! Identity domain events emitted for audit and outbox recording.

use crate::identity::two_factor::TwoFactorMethod;
use crate::ids::{AccountId, DeviceId, InvitationId, RecoveryId, SessionId};
use crate::time::Timestamp;

/// Domain events produced by Identity state transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainEvent {
    /// A new account registered.
    AccountRegistered {
        account_id: AccountId,
        now: Timestamp,
    },
    /// Email ownership was verified.
    EmailVerified {
        account_id: AccountId,
        now: Timestamp,
    },
    /// Login succeeded and issued a session.
    LoginSucceeded {
        account_id: AccountId,
        session_id: SessionId,
        device_id: DeviceId,
        now: Timestamp,
    },
    /// Login attempt failed.
    LoginFailed {
        account_id: AccountId,
        now: Timestamp,
    },
    /// Session was issued.
    SessionIssued {
        account_id: AccountId,
        session_id: SessionId,
        device_id: DeviceId,
        now: Timestamp,
    },
    /// Session was revoked.
    SessionRevoked {
        account_id: AccountId,
        session_id: SessionId,
        now: Timestamp,
    },
    /// Session was rotated on privilege change.
    SessionRotated {
        account_id: AccountId,
        old_session_id: SessionId,
        new_session_id: SessionId,
        now: Timestamp,
    },
    /// A second-factor method was enrolled/confirmed.
    TwoFactorEnrolled {
        account_id: AccountId,
        method: TwoFactorMethod,
        now: Timestamp,
    },
    /// A second-factor method was removed.
    TwoFactorRemoved {
        account_id: AccountId,
        method: TwoFactorMethod,
        now: Timestamp,
    },
    /// Account recovery credential was consumed.
    RecoveryUsed {
        account_id: AccountId,
        recovery_id: RecoveryId,
        now: Timestamp,
    },
    /// An operator performed a break-glass or administrative action.
    OperatorAction {
        action: &'static str,
        target_account_id: Option<AccountId>,
        now: Timestamp,
    },
    /// An invitation was consumed during registration.
    InvitationConsumed {
        invitation_id: InvitationId,
        account_id: AccountId,
        now: Timestamp,
    },
    /// Account deletion was requested.
    AccountDeletionRequested {
        account_id: AccountId,
        now: Timestamp,
    },
    /// Account deletion completed.
    AccountDeleted {
        account_id: AccountId,
        now: Timestamp,
    },
}
