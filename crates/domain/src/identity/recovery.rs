//! Recovery-key enrollment and one-time replacement rules.

use crate::error::DomainError;
use crate::identity::credential::OpaqueRecord;
use crate::ids::{AccountId, RecoveryId};
use crate::time::Timestamp;

/// Recovery OPAQUE credential enrollment for an account.
///
/// Invariant: when a new login credential is set via recovery (or password
/// change), the old recovery credential is invalidated and a fresh replacement
/// must be generated client-side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryEnrollment {
    id: RecoveryId,
    account_id: AccountId,
    recovery_file: OpaqueRecord,
    generation: u32,
    enrolled_at: Timestamp,
    invalidated_at: Option<Timestamp>,
    used_at: Option<Timestamp>,
}

impl RecoveryEnrollment {
    /// Enrolls a recovery OPAQUE credential (generation 1).
    #[must_use]
    pub fn enroll(
        id: RecoveryId,
        account_id: AccountId,
        recovery_file: OpaqueRecord,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            account_id,
            recovery_file,
            generation: 1,
            enrolled_at: now,
            invalidated_at: None,
            used_at: None,
        }
    }

    /// Rebuilds a recovery enrollment from persistence.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the seven stored recovery fields"
    )]
    pub fn restore(
        id: RecoveryId,
        account_id: AccountId,
        recovery_file: OpaqueRecord,
        generation: u32,
        enrolled_at: Timestamp,
        invalidated_at: Option<Timestamp>,
        used_at: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        if generation == 0 {
            return Err(DomainError::InvalidPersistedState { entity: "recovery" });
        }
        Ok(Self {
            id,
            account_id,
            recovery_file,
            generation,
            enrolled_at,
            invalidated_at,
            used_at,
        })
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> RecoveryId {
        self.id
    }

    /// Owning account.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Opaque OPAQUE recovery file.
    #[must_use]
    pub fn recovery_file(&self) -> &OpaqueRecord {
        &self.recovery_file
    }

    /// Generation counter.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Enrollment timestamp.
    #[must_use]
    pub const fn enrolled_at(&self) -> Timestamp {
        self.enrolled_at
    }

    /// Invalidation timestamp, if invalidated.
    #[must_use]
    pub const fn invalidated_at(&self) -> Option<Timestamp> {
        self.invalidated_at
    }

    /// Use timestamp, if consumed.
    #[must_use]
    pub const fn used_at(&self) -> Option<Timestamp> {
        self.used_at
    }

    /// Whether this recovery credential is currently valid for recovery login.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.invalidated_at.is_none() && self.used_at.is_none()
    }

    /// Consumes the recovery credential once and invalidates it.
    pub fn consume(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if !self.is_active() {
            return Err(DomainError::InvalidTransition {
                entity: "recovery",
                from: "inactive",
                action: "consume",
            });
        }
        self.used_at = Some(now);
        self.invalidated_at = Some(now);
        Ok(())
    }

    /// Invalidates the recovery credential (e.g. when a new login credential is set).
    pub fn invalidate(&mut self, now: Timestamp) {
        if self.invalidated_at.is_none() {
            self.invalidated_at = Some(now);
        }
    }

    /// Replaces the recovery credential with a newly generated one.
    pub fn replace(
        &mut self,
        new_recovery_file: OpaqueRecord,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(DomainError::InvalidPersistedState { entity: "recovery" })?;
        self.recovery_file = new_recovery_file;
        self.enrolled_at = now;
        self.invalidated_at = None;
        self.used_at = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn recovery_consume_invalidates_and_replace_reenables() {
        let mut rec = RecoveryEnrollment::enroll(
            RecoveryId::from_uuid(Uuid::nil()),
            AccountId::from_uuid(Uuid::nil()),
            OpaqueRecord::new(vec![1, 2, 3]).unwrap(),
            Timestamp::from_secs(10),
        );
        assert!(rec.is_active());
        rec.consume(Timestamp::from_secs(20)).unwrap();
        assert!(!rec.is_active());
        assert!(rec.consume(Timestamp::from_secs(21)).is_err());

        rec.replace(
            OpaqueRecord::new(vec![4, 5, 6]).unwrap(),
            Timestamp::from_secs(30),
        )
        .unwrap();
        assert!(rec.is_active());
        assert_eq!(rec.generation(), 2);
    }
}
