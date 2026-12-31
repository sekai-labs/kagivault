//! Scoped, expiring, revocable machine-identity environment grant.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{AccountId, EnvironmentId, IdentityGrantId, MachineIdentityId};
use crate::time::Timestamp;

/// Grants a `MachineIdentityId` access to an `EnvironmentId` via a
/// client-signed HPKE grant payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityGrant {
    id: IdentityGrantId,
    machine_identity_id: MachineIdentityId,
    environment_id: EnvironmentId,
    payload: OpaqueRecord,
    signature: [u8; 64],
    signer_account_id: AccountId,
    expires_at: Timestamp,
    revoked_at: Option<Timestamp>,
    created_at: Timestamp,
}

impl IdentityGrant {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        id: IdentityGrantId,
        machine_identity_id: MachineIdentityId,
        environment_id: EnvironmentId,
        payload: OpaqueRecord,
        signature: [u8; 64],
        signer_account_id: AccountId,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if expires_at <= now {
            return Err(DomainError::InvalidPersistedState {
                entity: "identity grant",
            });
        }
        Ok(Self {
            id,
            machine_identity_id,
            environment_id,
            payload,
            signature,
            signer_account_id,
            expires_at,
            revoked_at: None,
            created_at: now,
        })
    }

    /// Rebuilds an identity grant from persistence.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn restore(
        id: IdentityGrantId,
        machine_identity_id: MachineIdentityId,
        environment_id: EnvironmentId,
        payload: OpaqueRecord,
        signature: [u8; 64],
        signer_account_id: AccountId,
        expires_at: Timestamp,
        revoked_at: Option<Timestamp>,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            machine_identity_id,
            environment_id,
            payload,
            signature,
            signer_account_id,
            expires_at,
            revoked_at,
            created_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> IdentityGrantId {
        self.id
    }

    #[must_use]
    pub const fn machine_identity_id(&self) -> MachineIdentityId {
        self.machine_identity_id
    }

    #[must_use]
    pub const fn environment_id(&self) -> EnvironmentId {
        self.environment_id
    }

    #[must_use]
    pub fn payload(&self) -> &OpaqueRecord {
        &self.payload
    }

    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Account that signed the grant.
    #[must_use]
    pub const fn signer_account_id(&self) -> AccountId {
        self.signer_account_id
    }

    /// Restores the signer identifier from persistence.
    pub fn restore_signer(&mut self, signer_account_id: AccountId) {
        self.signer_account_id = signer_account_id;
    }

    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    #[must_use]
    pub fn is_usable(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }

    pub fn revoke(&mut self, now: Timestamp) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}
