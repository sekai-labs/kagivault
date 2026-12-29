//! Opaque credential records and login-failure tracking.

use core::fmt;

use crate::error::DomainError;
use crate::ids::{AccountId, CredentialId};
use crate::time::{Seconds, Timestamp};

/// Opaque server-stored cryptographic record (e.g., OPAQUE password file or
/// encrypted factor material).
///
/// `Debug` prints only the byte length so no cryptographic material leaks.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueRecord(Vec<u8>);

impl OpaqueRecord {
    /// Wraps non-empty opaque bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DomainError> {
        if bytes.is_empty() {
            return Err(DomainError::InvalidPersistedState {
                entity: "opaque record",
            });
        }
        Ok(Self(bytes))
    }

    /// Borrows the opaque bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for OpaqueRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueRecord(<redacted, {} bytes>)", self.0.len())
    }
}

/// Primary OPAQUE login credential record for an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecord {
    id: CredentialId,
    account_id: AccountId,
    password_file: OpaqueRecord,
    kdf_salt: [u8; 16],
    version: u32,
    updated_at: Timestamp,
    failed_attempts: u32,
    locked_until: Option<Timestamp>,
}

impl CredentialRecord {
    /// Creates the initial credential record (version 1).
    #[must_use]
    pub fn create(
        id: CredentialId,
        account_id: AccountId,
        password_file: OpaqueRecord,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            account_id,
            password_file,
            kdf_salt: [0u8; 16],
            version: 1,
            updated_at: now,
            failed_attempts: 0,
            locked_until: None,
        }
    }

    /// Attaches the client's 16-byte Argon2id salt to this credential record.
    #[must_use]
    pub const fn with_kdf_salt(mut self, kdf_salt: [u8; 16]) -> Self {
        self.kdf_salt = kdf_salt;
        self
    }

    /// Returns the stored 16-byte Argon2id salt.
    #[must_use]
    pub const fn kdf_salt(&self) -> [u8; 16] {
        self.kdf_salt
    }

    /// Rebuilds a credential record from persistence.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the seven stored credential fields"
    )]
    pub fn restore(
        id: CredentialId,
        account_id: AccountId,
        password_file: OpaqueRecord,
        version: u32,
        updated_at: Timestamp,
        failed_attempts: u32,
        locked_until: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        if version == 0 {
            return Err(DomainError::InvalidPersistedState {
                entity: "credential",
            });
        }
        Ok(Self {
            id,
            account_id,
            password_file,
            kdf_salt: [0u8; 16],
            version,
            updated_at,
            failed_attempts,
            locked_until,
        })
    }

    /// Credential identifier.
    #[must_use]
    pub const fn id(&self) -> CredentialId {
        self.id
    }

    /// Owning account.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Opaque OPAQUE password file.
    #[must_use]
    pub fn password_file(&self) -> &OpaqueRecord {
        &self.password_file
    }

    /// Monotonic credential version.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Last update timestamp.
    #[must_use]
    pub const fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// Consecutive failed login attempts since last success.
    #[must_use]
    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Lockout deadline, if currently locked out.
    #[must_use]
    pub const fn locked_until(&self) -> Option<Timestamp> {
        self.locked_until
    }

    /// Whether login attempts are currently locked out at `now`.
    #[must_use]
    pub fn is_locked(&self, now: Timestamp) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    /// Records a failed login attempt and applies lockout if `max_attempts` is reached.
    pub fn record_failure(
        &mut self,
        now: Timestamp,
        max_attempts: u32,
        lockout_duration: Seconds,
    ) -> Result<(), DomainError> {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if max_attempts > 0 && self.failed_attempts >= max_attempts {
            let until = now
                .checked_add(lockout_duration)
                .ok_or(DomainError::TimestampOverflow)?;
            self.locked_until = Some(until);
        }
        Ok(())
    }

    /// Resets failure counters after a successful login.
    pub fn record_success(&mut self) {
        self.failed_attempts = 0;
        self.locked_until = None;
    }

    /// Rotates the OPAQUE password file and increments the credential version.
    pub fn rotate(
        &mut self,
        new_password_file: OpaqueRecord,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        self.version = self
            .version
            .checked_add(1)
            .ok_or(DomainError::InvalidPersistedState {
                entity: "credential",
            })?;
        self.password_file = new_password_file;
        self.updated_at = now;
        self.record_success();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn opaque_record_redacts_debug_and_rejects_empty() {
        assert!(OpaqueRecord::new(Vec::new()).is_err());
        let rec = OpaqueRecord::new(vec![0xAA, 0xBB, 0xCC]).unwrap();
        assert_eq!(format!("{rec:?}"), "OpaqueRecord(<redacted, 3 bytes>)");
    }

    #[test]
    fn credential_locks_resets_and_rotates() {
        let mut cred = CredentialRecord::create(
            CredentialId::from_uuid(Uuid::nil()),
            AccountId::from_uuid(Uuid::nil()),
            OpaqueRecord::new(vec![1, 2, 3]).unwrap(),
            Timestamp::from_secs(100),
        );
        assert_eq!(cred.version(), 1);
        assert!(!cred.is_locked(Timestamp::from_secs(100)));

        cred.record_failure(Timestamp::from_secs(101), 2, Seconds::from_secs(60))
            .unwrap();
        assert!(!cred.is_locked(Timestamp::from_secs(101)));

        cred.record_failure(Timestamp::from_secs(102), 2, Seconds::from_secs(60))
            .unwrap();
        assert!(cred.is_locked(Timestamp::from_secs(102)));
        assert!(!cred.is_locked(Timestamp::from_secs(162)));

        cred.record_success();
        assert_eq!(cred.failed_attempts(), 0);
        assert!(!cred.is_locked(Timestamp::from_secs(102)));

        cred.rotate(
            OpaqueRecord::new(vec![4, 5, 6]).unwrap(),
            Timestamp::from_secs(200),
        )
        .unwrap();
        assert_eq!(cred.version(), 2);
        assert_eq!(cred.updated_at(), Timestamp::from_secs(200));
    }
}
