//! Second-factor methods and enrollment state.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{AccountId, TwoFactorId};
use crate::time::Timestamp;
use crate::value::SecretDigest;

/// A second-factor method.
///
/// A second factor protects account access only; it never supplies a vault
/// decryption key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TwoFactorMethod {
    /// TOTP authenticator.
    Totp,
    /// Emailed one-time code.
    Email,
    /// WebAuthn credential or passkey.
    WebAuthn,
    /// Single-use recovery code.
    RecoveryCode,
}

/// Policy controlling second-factor removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwoFactorPolicy {
    /// Whether at least one confirmed second factor is required.
    pub require_two_factor: bool,
    /// Remaining confirmed factors after removing the target factor.
    pub remaining_confirmed_factors: usize,
}

/// Enrollment of one method for one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoFactorEnrollment {
    id: Option<TwoFactorId>,
    account_id: AccountId,
    method: TwoFactorMethod,
    confirmed_at: Option<Timestamp>,
    encrypted_material: Option<OpaqueRecord>,
    material_digest: Option<SecretDigest>,
    key_version: u32,
    removed_at: Option<Timestamp>,
}

impl TwoFactorEnrollment {
    /// Starts enrollment; the method is not active until confirmed.
    #[must_use]
    pub const fn start(account_id: AccountId, method: TwoFactorMethod) -> Self {
        Self {
            id: None,
            account_id,
            method,
            confirmed_at: None,
            encrypted_material: None,
            material_digest: None,
            key_version: 1,
            removed_at: None,
        }
    }

    /// Starts enrollment with an explicit ID and server-encrypted factor material.
    #[must_use]
    pub const fn enroll_with_material(
        id: TwoFactorId,
        account_id: AccountId,
        method: TwoFactorMethod,
        encrypted_material: OpaqueRecord,
        material_digest: SecretDigest,
        key_version: u32,
    ) -> Self {
        Self {
            id: Some(id),
            account_id,
            method,
            confirmed_at: None,
            encrypted_material: Some(encrypted_material),
            material_digest: Some(material_digest),
            key_version,
            removed_at: None,
        }
    }

    /// Rebuilds a second-factor enrollment from persistence.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the eight stored two-factor fields"
    )]
    #[must_use]
    pub const fn restore(
        id: Option<TwoFactorId>,
        account_id: AccountId,
        method: TwoFactorMethod,
        confirmed_at: Option<Timestamp>,
        encrypted_material: Option<OpaqueRecord>,
        material_digest: Option<SecretDigest>,
        key_version: u32,
        removed_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            account_id,
            method,
            confirmed_at,
            encrypted_material,
            material_digest,
            key_version,
            removed_at,
        }
    }

    /// Factor identifier, if assigned.
    #[must_use]
    pub const fn id(&self) -> Option<TwoFactorId> {
        self.id
    }

    /// Server-encrypted factor material (never plaintext).
    #[must_use]
    pub fn encrypted_material(&self) -> Option<&OpaqueRecord> {
        self.encrypted_material.as_ref()
    }

    /// Digest of the factor material, if present.
    #[must_use]
    pub const fn material_digest(&self) -> Option<SecretDigest> {
        self.material_digest
    }

    /// Deployment key version used to encrypt the factor material.
    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    /// Removal timestamp, if removed.
    #[must_use]
    pub const fn removed_at(&self) -> Option<Timestamp> {
        self.removed_at
    }

    /// Whether the factor is confirmed and not removed.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.confirmed_at.is_some() && self.removed_at.is_none()
    }

    /// Removes the factor, enforcing `TwoFactorPolicy`.
    pub fn remove(&mut self, now: Timestamp, policy: TwoFactorPolicy) -> Result<(), DomainError> {
        if self.removed_at.is_some() {
            return Err(DomainError::InvalidTransition {
                entity: "two-factor enrollment",
                from: "removed",
                action: "remove",
            });
        }
        if policy.require_two_factor && self.is_active() && policy.remaining_confirmed_factors == 0
        {
            return Err(DomainError::InvalidTransition {
                entity: "two-factor enrollment",
                from: "last required factor",
                action: "remove",
            });
        }
        self.removed_at = Some(now);
        Ok(())
    }

    /// Owning account.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Method.
    #[must_use]
    pub const fn method(&self) -> TwoFactorMethod {
        self.method
    }

    /// Confirmation time, if confirmed.
    #[must_use]
    pub const fn confirmed_at(&self) -> Option<Timestamp> {
        self.confirmed_at
    }

    /// Whether the method is active.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        self.confirmed_at.is_some()
    }

    /// Replaces encrypted factor material after a verification step advances it.
    pub fn replace_material(
        &mut self,
        encrypted_material: OpaqueRecord,
        material_digest: SecretDigest,
        key_version: u32,
    ) {
        self.encrypted_material = Some(encrypted_material);
        self.material_digest = Some(material_digest);
        self.key_version = key_version;
    }

    /// Confirms enrollment once.
    pub fn confirm(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.confirmed_at.is_some() {
            return Err(DomainError::InvalidTransition {
                entity: "two-factor enrollment",
                from: "confirmed",
                action: "confirm",
            });
        }
        self.confirmed_at = Some(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{TwoFactorEnrollment, TwoFactorMethod};
    use crate::ids::AccountId;
    use crate::time::Timestamp;
    use uuid::Uuid;

    #[test]
    fn enrollment_confirms_once() {
        let mut enrollment =
            TwoFactorEnrollment::start(AccountId::from_uuid(Uuid::nil()), TwoFactorMethod::Totp);
        assert!(!enrollment.is_confirmed());
        enrollment.confirm(Timestamp::from_secs(1)).unwrap();
        assert!(enrollment.is_confirmed());
        assert!(enrollment.confirm(Timestamp::from_secs(2)).is_err());
    }
}
