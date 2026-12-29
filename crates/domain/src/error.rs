//! Domain failures.
//!
//! Errors describe violated invariants and carry no user data beyond bounded
//! facts such as a maximum length.

use core::fmt;

/// A violated domain invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainError {
    /// The address does not satisfy the conservative email shape.
    InvalidEmail,
    /// A display name is empty after trimming or exceeds the limit.
    InvalidDisplayName { max_bytes: usize },
    /// A device name is empty after trimming or exceeds the limit.
    InvalidDeviceName { max_bytes: usize },
    /// Email must be verified before this action.
    EmailNotVerified,
    /// Idle or absolute session lifetime is zero, or idle exceeds absolute.
    InvalidSessionPolicy,
    /// A timestamp could not be extended without overflow.
    TimestampOverflow,
    /// The session's idle or absolute deadline has passed.
    SessionExpired,
    /// The session was revoked.
    SessionRevoked,
    /// The session has not completed its second factor.
    SessionNotActive,
    /// The aggregate cannot perform the action in its current state.
    InvalidTransition {
        entity: &'static str,
        from: &'static str,
        action: &'static str,
    },
    /// Stored fields violate an aggregate invariant.
    InvalidPersistedState { entity: &'static str },
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail => f.write_str("invalid email address"),
            Self::InvalidDisplayName { max_bytes } => {
                write!(f, "display name must be 1 to {max_bytes} bytes")
            }
            Self::InvalidDeviceName { max_bytes } => {
                write!(f, "device name must be 1 to {max_bytes} bytes")
            }
            Self::EmailNotVerified => f.write_str("email must be verified first"),
            Self::InvalidSessionPolicy => {
                f.write_str("session policy requires 0 < idle <= absolute")
            }
            Self::TimestampOverflow => f.write_str("timestamp overflow"),
            Self::SessionExpired => f.write_str("session expired"),
            Self::SessionRevoked => f.write_str("session revoked"),
            Self::SessionNotActive => f.write_str("session is not active"),
            Self::InvalidTransition {
                entity,
                from,
                action,
            } => write!(f, "{entity} in state {from} cannot {action}"),
            Self::InvalidPersistedState { entity } => {
                write!(f, "stored {entity} state violates invariants")
            }
        }
    }
}

impl core::error::Error for DomainError {}
