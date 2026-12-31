//! Access-layer permission metadata (cryptographic key grants live in Vault).

use crate::ids::{AccountId, CollectionId, EnvironmentId, OrganizationId};
use crate::time::Timestamp;

/// Non-cryptographic access permission linking an account to a collection.
///
/// A cryptographic `KeyGrant` is still required to decrypt collection data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectionAccessGrant {
    pub organization_id: OrganizationId,
    pub collection_id: CollectionId,
    pub account_id: AccountId,
    pub can_write: bool,
    pub granted_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
}

impl CollectionAccessGrant {
    /// Whether the permission is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// Revokes the permission (idempotent).
    pub fn revoke(&mut self, now: Timestamp) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}

/// Non-cryptographic access permission linking an account to an environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvironmentAccessGrant {
    pub environment_id: EnvironmentId,
    pub account_id: AccountId,
    pub can_read: bool,
    pub can_write: bool,
    pub granted_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
}

impl EnvironmentAccessGrant {
    /// Whether the permission is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// Revokes the permission (idempotent).
    pub fn revoke(&mut self, now: Timestamp) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}
