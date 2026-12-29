//! Use-case failures.

use core::fmt;

use kagivault_domain::DomainError;

use crate::ports::StoreError;

/// A failed use case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationError {
    /// A domain invariant rejected the operation.
    Domain(DomainError),
    /// The target is absent or not visible to the principal.
    ///
    /// Authorization failures that could reveal another tenant's data use this
    /// variant too, so not-found and not-permitted are indistinguishable.
    NotFound,
    /// The principal may act, but the target's state forbids it.
    Forbidden,
    /// Authentication failed (invalid credential, locked account, or bad token).
    Unauthorized,
    /// A resource or uniqueness constraint conflicted.
    Conflict,
    /// Rate limit exceeded.
    RateLimited,
    /// Cryptographic port operation failed.
    Crypto,
    /// The persistence layer failed.
    Store(StoreError),
}

impl fmt::Display for ApplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(error) => write!(f, "domain error: {error}"),
            Self::NotFound => f.write_str("not found"),
            Self::Forbidden => f.write_str("forbidden"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::Conflict => f.write_str("conflict"),
            Self::RateLimited => f.write_str("rate limited"),
            Self::Crypto => f.write_str("cryptographic operation failed"),
            Self::Store(error) => write!(f, "store error: {error}"),
        }
    }
}

impl core::error::Error for ApplicationError {}

impl From<DomainError> for ApplicationError {
    fn from(error: DomainError) -> Self {
        Self::Domain(error)
    }
}

impl From<StoreError> for ApplicationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}
