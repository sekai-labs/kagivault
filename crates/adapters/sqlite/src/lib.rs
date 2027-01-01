//! SQLite adapter for the Identity unit-of-work ports.
//!
//! Identifiers are stored as 16-byte `BLOB` UUIDs and timestamps as ISO-8601
//! UTC `TEXT`. Queries are compile-time checked by SQLx against the offline
//! metadata in this crate's `.sqlx` directory.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use kagivault_application::StoreError;
use kagivault_domain::{SecretDigest, Timestamp};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

pub mod certificate;
pub mod identity;
pub mod org;
pub(crate) mod paging;
pub mod secrets;
pub mod vault;

/// SQLite-backed Identity store.
#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SqliteStore(<pool>)")
    }
}

impl SqliteStore {
    /// Connects to a SQLite database, creating the file if missing.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(url)
            .map_err(|_| StoreError::Unavailable)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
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

pub(crate) fn timestamp_parse(text: Option<&str>) -> Result<Option<Timestamp>, StoreError> {
    text.map(|value| {
        OffsetDateTime::parse(value, &Rfc3339)
            .map(|parsed| Timestamp::from_secs(parsed.unix_timestamp()))
            .map_err(|_| StoreError::Corrupt)
    })
    .transpose()
}

pub(crate) fn timestamp_text(value: Option<Timestamp>) -> Result<Option<String>, StoreError> {
    value
        .map(|timestamp| {
            let parsed = OffsetDateTime::from_unix_timestamp(timestamp.as_secs())
                .map_err(|_| StoreError::Corrupt)?;
            parsed.format(&Rfc3339).map_err(|_| StoreError::Corrupt)
        })
        .transpose()
}
