//! MySQL adapter for the certificate inventory port.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{
    ListQuery, Page, PageSpec, SearchCol, SqlValue, ValueKind,
};
use kagivault_application::ports::{CertificateUnitOfWork, CertificateUnitOfWorkFactory};
use kagivault_domain::{
    AuditEvent, Certificate, CertificateId, CertificateSource, OrganizationId, Timestamp,
};
use sqlx::{MySql, Row as _, Transaction};
use time::PrimitiveDateTime;

use crate::{
    MySqlStore, map_error, paging::KeyKind, paging::fetch_in, paging::fetch_page,
    paging::hydrate_page, timestamp_from, timestamp_value, uuid_from,
};

const CERTIFICATE_SEARCH: &[SearchCol] = &[
    SearchCol {
        expr: "name",
        hex_uuid: false,
    },
    SearchCol {
        expr: "domains",
        hex_uuid: false,
    },
    SearchCol {
        expr: "issuer",
        hex_uuid: false,
    },
    SearchCol {
        expr: "serial",
        hex_uuid: false,
    },
];

const CERTIFICATE_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "not_after",
        "not_after",
        "CAST(UNIX_TIMESTAMP(not_after) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    ("name", "name", "LOWER(name)", ValueKind::Text),
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const CERTIFICATE_ALERT_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "not_after",
        "not_after",
        "CAST(UNIX_TIMESTAMP(not_after) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    ("name", "name", "LOWER(name)", ValueKind::Text),
];

#[async_trait]
impl CertificateUnitOfWorkFactory for MySqlStore {
    async fn begin(&self) -> Result<Box<dyn CertificateUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(MySqlCertUow { tx }))
    }
}

struct MySqlCertUow {
    tx: Transaction<'static, MySql>,
}

#[async_trait]
impl CertificateUnitOfWork for MySqlCertUow {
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
        let not_before = timestamp_value(cert.not_before())?;
        let not_after = timestamp_value(cert.not_after())?;
        let created = timestamp_value(cert.created_at())?;
        let updated = timestamp_value(cert.updated_at())?;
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

    async fn list_certificates_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Certificate>, StoreError> {
        let spec = PageSpec {
            search: CERTIFICATE_SEARCH,
            sorts: CERTIFICATE_SORTS,
            default_sort: "not_after",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM certificates WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, name, domains, serial, fingerprint_sha256, issuer, pem, \
             source, not_before, not_after, created_at, updated_at, LOWER(HEX(id)) AS page_key \
             FROM certificates WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, cert_from_row)?;
        Ok(Page { items, next_cursor })
    }

    async fn list_certificate_alerts_page(
        &mut self,
        org_id: OrganizationId,
        cutoff: Timestamp,
        query: &ListQuery,
    ) -> Result<Page<Certificate>, StoreError> {
        let spec = PageSpec {
            search: CERTIFICATE_SEARCH,
            sorts: CERTIFICATE_ALERT_SORTS,
            default_sort: "not_after",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM certificates WHERE organization_id = ? AND not_after <= ?",
            &[
                SqlValue::Uuid(org.to_string()),
                SqlValue::Timestamp(cutoff.as_secs()),
            ],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, name, domains, serial, fingerprint_sha256, issuer, pem, \
             source, not_before, not_after, created_at, updated_at, LOWER(HEX(id)) AS page_key \
             FROM certificates WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, cert_from_row)?;
        Ok(Page { items, next_cursor })
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        let id = event.id().as_uuid();
        let org = event
            .organization_id()
            .map(|o| o.as_uuid().as_bytes().to_vec());
        let actor = event
            .actor_account_id()
            .map(|a| a.as_uuid().as_bytes().to_vec());
        let occurred = timestamp_value(event.occurred_at())?;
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

fn cert_from_row(row: sqlx::mysql::MySqlRow) -> Result<Certificate, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let domains: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let serial: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let fingerprint: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let issuer: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let pem: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let source: String = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let not_before: PrimitiveDateTime = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
    let not_after: PrimitiveDateTime = row.try_get(10).map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get(11).map_err(|_| StoreError::Corrupt)?;
    let updated: PrimitiveDateTime = row.try_get(12).map_err(|_| StoreError::Corrupt)?;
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
        timestamp_from(not_before),
        timestamp_from(not_after),
        timestamp_from(created),
        timestamp_from(updated),
    ))
}
