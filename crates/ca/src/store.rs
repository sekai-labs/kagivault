//! Isolated SQLite store for issued and revoked certificate serials.

use sqlx::SqlitePool;
use sqlx::sqlite::SqliteConnectOptions;
use std::str::FromStr as _;

use crate::error::CaError;
use crate::signer::SignedCertificate;

/// SQLite-backed store for `kagivault-ca`.
#[derive(Clone, Debug)]
pub struct CaStore {
    pool: SqlitePool,
}

impl CaStore {
    /// Connects to SQLite and creates CA tables if missing.
    pub async fn connect_and_migrate(db_url: &str) -> Result<Self, CaError> {
        let opts = SqliteConnectOptions::from_str(db_url)
            .map_err(|_| CaError::Config("invalid sqlite URL"))?
            .create_if_missing(true);
        let pool = SqlitePool::connect_with(opts)
            .await
            .map_err(|_| CaError::Store("failed to connect to CA SQLite database"))?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS issued_certs (
                serial TEXT PRIMARY KEY,
                profile TEXT NOT NULL,
                subject TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL,
                not_before INTEGER NOT NULL,
                not_after INTEGER NOT NULL,
                revoked_at INTEGER NULL,
                created_at INTEGER NOT NULL
            )
            "#,
        )
        .execute(&pool)
        .await
        .map_err(|_| CaError::Store("failed to migrate CA database"))?;

        Ok(Self { pool })
    }

    /// Records a newly signed leaf certificate.
    pub async fn record_issued(
        &self,
        cert: &SignedCertificate,
        profile: &str,
        now: i64,
    ) -> Result<(), CaError> {
        sqlx::query(
            r#"
            INSERT INTO issued_certs
                (serial, profile, subject, fingerprint_sha256, not_before, not_after, revoked_at, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)
            "#,
        )
        .bind(&cert.serial_hex)
        .bind(profile)
        .bind(&cert.subject)
        .bind(&cert.fingerprint_sha256)
        .bind(cert.not_before)
        .bind(cert.not_after)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|_| CaError::Store("failed to record issued certificate"))?;
        Ok(())
    }

    /// Marks an issued serial as revoked.
    pub async fn revoke_serial(&self, serial: &str, now: i64) -> Result<bool, CaError> {
        let res = sqlx::query(
            "UPDATE issued_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE serial = ?2",
        )
        .bind(now)
        .bind(serial)
        .execute(&self.pool)
        .await
        .map_err(|_| CaError::Store("failed to revoke certificate"))?;
        Ok(res.rows_affected() > 0)
    }

    /// Lists all revoked `(serial, revoked_at)` pairs for CRL generation.
    pub async fn list_revoked(&self) -> Result<Vec<(String, i64)>, CaError> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT serial, revoked_at FROM issued_certs WHERE revoked_at IS NOT NULL ORDER BY revoked_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| CaError::Store("failed to query revoked certificates"))?;
        Ok(rows)
    }
}
