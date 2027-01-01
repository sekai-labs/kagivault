//! MySQL adapter for the Identity unit-of-work ports.
//!
//! Identifiers are 16-byte `BINARY` UUID values and timestamps are UTC
//! `DATETIME(6)`. Writes use update-then-insert so a unique email conflict is
//! reported instead of silently merging rows.

use std::fmt;

use kagivault_application::StoreError;
use kagivault_domain::{SecretDigest, Timestamp};
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use time::{OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;

pub mod certificate;
pub mod identity;
pub mod org;
mod paging;
pub mod secrets;
pub mod vault;

/// MySQL-backed Identity store.
#[derive(Clone)]
pub struct MySqlStore {
    pool: MySqlPool,
}

impl fmt::Debug for MySqlStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MySqlStore(<pool>)")
    }
}

impl MySqlStore {
    /// Connects to a MySQL database.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = MySqlPoolOptions::new()
            .max_connections(5)
            .connect(url)
            .await
            .map_err(map_error)?;
        Ok(Self { pool })
    }

    /// Applies this adapter's forward-only migrations.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        Ok(())
    }

    /// Deletes all Identity rows. Used by the repository contract suite.
    pub async fn clear(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_error)?;
        sqlx::query!("DELETE FROM identity_events")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM emergency_access_grants")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM two_factor_enrollments")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM recovery_enrollments")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM credentials")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM invitations")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query("DELETE FROM account_keys")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM machine_identities")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM sessions")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM devices")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM accounts")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        tx.commit().await.map_err(map_error)
    }
}

pub(crate) fn map_error(error: sqlx::Error) -> StoreError {
    if error
        .as_database_error()
        .is_some_and(|error| error.is_unique_violation())
    {
        StoreError::Conflict
    } else {
        StoreError::Unavailable
    }
}

pub(crate) fn uuid_from(bytes: &[u8]) -> Result<Uuid, StoreError> {
    Uuid::from_slice(bytes).map_err(|_| StoreError::Corrupt)
}

pub(crate) fn digest_from(bytes: &[u8]) -> Result<SecretDigest, StoreError> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| StoreError::Corrupt)?;
    Ok(SecretDigest::from_bytes(array))
}

pub(crate) fn timestamp_value(timestamp: Timestamp) -> Result<PrimitiveDateTime, StoreError> {
    let parsed = OffsetDateTime::from_unix_timestamp(timestamp.as_secs())
        .map_err(|_| StoreError::Corrupt)?;
    Ok(PrimitiveDateTime::new(parsed.date(), parsed.time()))
}

pub(crate) fn opt_timestamp_value(
    timestamp: Option<Timestamp>,
) -> Result<Option<PrimitiveDateTime>, StoreError> {
    timestamp.map(timestamp_value).transpose()
}

pub(crate) fn timestamp_from(value: PrimitiveDateTime) -> Timestamp {
    Timestamp::from_secs(value.assume_utc().unix_timestamp())
}
