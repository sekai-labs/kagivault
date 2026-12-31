//! SQLite adapter for the certificate inventory port.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::ports::{CertificateUnitOfWork, CertificateUnitOfWorkFactory};
use kagivault_domain::{AuditEvent, Certificate, CertificateId, CertificateSource, OrganizationId};
use sqlx::{Row as _, Sqlite, Transaction};

use crate::{SqliteStore, map_error, timestamp_parse, timestamp_text, uuid_from};

impl SqliteStore {
    /// Deletes all certificate rows. Used by tests.
    pub async fn clear_certificates(&self) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM certificates")
            .execute(&self.pool)
            .await
            .map_err(map_error)?;
        Ok(())
    }
}

#[async_trait]
impl CertificateUnitOfWorkFactory for SqliteStore {
    async fn begin(&self) -> Result<Box<dyn CertificateUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(SqliteCertUow { tx }))
    }
}

struct SqliteCertUow {
    tx: Transaction<'static, Sqlite>,
}

#[async_trait]
impl CertificateUnitOfWork for SqliteCertUow {
    async fn get_certificate(
        &mut self,
        id: CertificateId,
    ) -> Result<Option<Certificate>, StoreError> {
        let id = id.as_uuid();
        let row = sqlx::query(
            r#"SELECT id, organization_id, name, domains, serial, fingerprint_sha256, issuer,
                      pem, source, not_before, not_after, created_at, updated_at
               FROM certificates WHERE id = ?"#,
        )
        .bind(id.as_bytes().as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(cert_from_row).transpose()
    }

    async fn put_certificate(&mut self, cert: &Certificate) -> Result<(), StoreError> {
        let id = cert.id().as_uuid();
        let org = cert.organization_id().as_uuid();
        let domains = cert.domains().join("\n");
        let not_before = timestamp_text(Some(cert.not_before()))?.ok_or(StoreError::Corrupt)?;
        let not_after = timestamp_text(Some(cert.not_after()))?.ok_or(StoreError::Corrupt)?;
        let created = timestamp_text(Some(cert.created_at()))?.ok_or(StoreError::Corrupt)?;
        let updated = timestamp_text(Some(cert.updated_at()))?.ok_or(StoreError::Corrupt)?;
        let exists = sqlx::query("SELECT 1 FROM certificates WHERE id = ?")
            .bind(id.as_bytes().as_slice())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_error)?
            .is_some();
        if exists {
            sqlx::query(
                r#"UPDATE certificates SET organization_id = ?, name = ?, domains = ?, serial = ?,
                       fingerprint_sha256 = ?, issuer = ?, pem = ?, source = ?, not_before = ?,
                       not_after = ?, updated_at = ? WHERE id = ?"#,
            )
            .bind(org.as_bytes().as_slice())
            .bind(cert.name())
            .bind(domains)
            .bind(cert.serial())
            .bind(cert.fingerprint_sha256())
            .bind(cert.issuer())
            .bind(cert.pem())
            .bind(cert.source().as_str())
            .bind(not_before)
            .bind(not_after)
            .bind(updated)
            .bind(id.as_bytes().as_slice())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        } else {
            sqlx::query(
                r#"INSERT INTO certificates
                   (id, organization_id, name, domains, serial, fingerprint_sha256, issuer, pem,
                    source, not_before, not_after, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(id.as_bytes().as_slice())
            .bind(org.as_bytes().as_slice())
            .bind(cert.name())
            .bind(domains)
            .bind(cert.serial())
            .bind(cert.fingerprint_sha256())
            .bind(cert.issuer())
            .bind(cert.pem())
            .bind(cert.source().as_str())
            .bind(not_before)
            .bind(not_after)
            .bind(created)
            .bind(updated)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn delete_certificate(&mut self, id: CertificateId) -> Result<bool, StoreError> {
        let id = id.as_uuid();
        let res = sqlx::query("DELETE FROM certificates WHERE id = ?")
            .bind(id.as_bytes().as_slice())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_certificates(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Certificate>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query(
            r#"SELECT id, organization_id, name, domains, serial, fingerprint_sha256, issuer,
                      pem, source, not_before, not_after, created_at, updated_at
               FROM certificates WHERE organization_id = ? ORDER BY not_after ASC"#,
        )
        .bind(org.as_bytes().as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(cert_from_row).collect()
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        let id = event.id().as_uuid();
        let org = event
            .organization_id()
            .map(|o| o.as_uuid().as_bytes().to_vec());
        let actor = event
            .actor_account_id()
            .map(|a| a.as_uuid().as_bytes().to_vec());
        let occurred = timestamp_text(Some(event.occurred_at()))?.ok_or(StoreError::Corrupt)?;
        sqlx::query(
            r#"INSERT INTO audit_events (id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(id.as_bytes().as_slice())
        .bind(org)
        .bind(actor)
        .bind(event.subject_id())
        .bind(event.action())
        .bind(event.outcome().as_str())
        .bind(event.metadata())
        .bind(occurred)
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn cert_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Certificate, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let domains: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let serial: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let fingerprint: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let issuer: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let pem: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let source: String = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let not_before: String = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
    let not_after: String = row.try_get(10).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(11).map_err(|_| StoreError::Corrupt)?;
    let updated: String = row.try_get(12).map_err(|_| StoreError::Corrupt)?;
    Ok(Certificate::restore(
        CertificateId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        name,
        domains
            .lines()
            .filter(|d| !d.is_empty())
            .map(str::to_owned)
            .collect(),
        serial,
        fingerprint,
        issuer,
        pem,
        CertificateSource::parse(&source).map_err(|_| StoreError::Corrupt)?,
        timestamp_parse(Some(&not_before))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&not_after))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&updated))?.ok_or(StoreError::Corrupt)?,
    ))
}
