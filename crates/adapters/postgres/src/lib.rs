//! PostgreSQL adapter for the Identity unit-of-work ports.
//!
//! Identifiers are native `UUID` values and timestamps are `TIMESTAMPTZ`.
//! Queries are compile-time checked by SQLx against the offline metadata in
//! this crate's `.sqlx` directory.

use std::fmt;

use kagivault_application::StoreError;
use kagivault_domain::{SecretDigest, Timestamp};
use sqlx::postgres::{PgPool, PgPoolOptions};
use time::OffsetDateTime;

pub mod certificate;
pub mod identity;
pub mod org;
pub(crate) mod paging;
pub mod secrets;
pub mod vault;

/// PostgreSQL-backed Identity store.
#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl fmt::Debug for PgStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgStore(<pool>)")
    }
}

impl PgStore {
    /// Connects to a PostgreSQL database.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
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

pub(crate) fn digest_from(bytes: &[u8]) -> Result<SecretDigest, StoreError> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| StoreError::Corrupt)?;
    Ok(SecretDigest::from_bytes(array))
}

pub(crate) fn timestamp_value(timestamp: Timestamp) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::from_unix_timestamp(timestamp.as_secs()).map_err(|_| StoreError::Corrupt)
}

pub(crate) fn opt_timestamp_value(
    timestamp: Option<Timestamp>,
) -> Result<Option<OffsetDateTime>, StoreError> {
    timestamp.map(timestamp_value).transpose()
}

pub(crate) fn timestamp_from(value: OffsetDateTime) -> Timestamp {
    Timestamp::from_secs(value.unix_timestamp())
}
