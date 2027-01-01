//! Application layer for Kagivault.
//!
//! Use cases load aggregates through the unit-of-work port, authorize the
//! principal against the target inside the use case, mutate, persist, and
//! commit. A unit of work that is dropped without committing leaves no effect.
//!
//! The crate depends only on [`kagivault_domain`]. It has no cryptography,
//! serialization, HTTP, or SQL dependency; adapters implement the ports in
//! [`ports`] and the composition root supplies clocks, identifiers, and
//! entropy.

pub mod certificate;
pub mod error;
pub mod identity;
pub mod organization;
pub mod pagination;
pub mod ports;
pub mod secrets;
pub mod vault;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use error::ApplicationError;
pub use identity::{
    activate_session, refresh_session, register_device, revoke_session, verify_email,
};
pub use pagination::{
    DEFAULT_LIMIT, Dialect, KeyValue, ListQuery, MAX_LIMIT, Page, PageSpec, SortDir, SqlValue,
    ValueKind,
};
pub use ports::{
    Clock, Entropy, EntropyError, IdGenerator, IdentityUnitOfWork, IdentityUnitOfWorkFactory,
    MailerError, MailerPort, StoreError,
};

#[cfg(test)]
mod tests;
