//! PostgreSQL adapter for the certificate inventory port.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{ListQuery, Page, PageSpec, SearchCol, ValueKind};
use kagivault_application::ports::{CertificateUnitOfWork, CertificateUnitOfWorkFactory};
use kagivault_domain::{
    AuditEvent, Certificate, CertificateId, CertificateSource, OrganizationId, Timestamp,
};
use sqlx::{Postgres, Row as _, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::paging::{TenantBind, in_page_order, page_ids, page_uuid, rows_for_keys};
use crate::{PgStore, map_error, timestamp_from, timestamp_value};

#[async_trait]
impl CertificateUnitOfWorkFactory for PgStore {
    async fn begin(&self) -> Result<Box<dyn CertificateUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(PgCertUow { tx }))
    }
}

struct PgCertUow {
    tx: Transaction<'static, Postgres>,
}

#[async_trait]
impl CertificateUnitOfWork for PgCertUow {
    async fn get_certificate(
        &mut self,
        id: CertificateId,
    ) -> Result<Option<Certificate>, StoreError> {
        let row = sqlx::query(
            r#"SELECT id, organization_id, name, domains, serial, fingerprint_sha256, issuer,
                      pem, source, not_before, not_after, created_at, updated_at
               FROM certificates WHERE id = $1"#,
        )
        .bind(id.as_uuid())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(cert_from_row).transpose()
    }

    async fn put_certificate(&mut self, cert: &Certificate) -> Result<(), StoreError> {
        let domains = cert.domains().join("\n");
        sqlx::query(
            r#"INSERT INTO certificates
               (id, organization_id, name, domains, serial, fingerprint_sha256, issuer, pem,
                source, not_before, not_after, created_at, updated_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
               ON CONFLICT (id) DO UPDATE SET
                 organization_id = EXCLUDED.organization_id,
                 name = EXCLUDED.name, domains = EXCLUDED.domains,
                 serial = EXCLUDED.serial, fingerprint_sha256 = EXCLUDED.fingerprint_sha256,
                 issuer = EXCLUDED.issuer, pem = EXCLUDED.pem, source = EXCLUDED.source,
                 not_before = EXCLUDED.not_before, not_after = EXCLUDED.not_after,
                 updated_at = EXCLUDED.updated_at"#,
        )
        .bind(cert.id().as_uuid())
        .bind(cert.organization_id().as_uuid())
        .bind(cert.name())
        .bind(domains)
        .bind(cert.serial())
        .bind(cert.fingerprint_sha256())
        .bind(cert.issuer())
        .bind(cert.pem())
        .bind(cert.source().as_str())
        .bind(timestamp_value(cert.not_before())?)
        .bind(timestamp_value(cert.not_after())?)
        .bind(timestamp_value(cert.created_at())?)
        .bind(timestamp_value(cert.updated_at())?)
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn delete_certificate(&mut self, id: CertificateId) -> Result<bool, StoreError> {
        let res = sqlx::query("DELETE FROM certificates WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_certificates(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Certificate>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT id, organization_id, name, domains, serial, fingerprint_sha256, issuer,
                      pem, source, not_before, not_after, created_at, updated_at
               FROM certificates WHERE organization_id = $1 ORDER BY not_after ASC"#,
        )
        .bind(org_id.as_uuid())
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
            search: &[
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
            ],
            sorts: &[
                (
                    "not_after",
                    "not_after",
                    "(EXTRACT(EPOCH FROM not_after))::bigint",
                    ValueKind::Timestamp,
                ),
                ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "not_after",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "certificates",
            "organization_id = $1",
            &[TenantBind::Uuid(org_id.as_uuid())],
            spec,
            query,
        )
        .await?;
        let keys = ids
            .iter()
            .map(|id| page_uuid(id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows_for_keys(
            &mut self.tx,
            "certificates",
            CERT_COLUMNS,
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((id, cert_from_row(row)?));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_certificate_alerts_page(
        &mut self,
        org_id: OrganizationId,
        cutoff: Timestamp,
        query: &ListQuery,
    ) -> Result<Page<Certificate>, StoreError> {
        let spec = PageSpec {
            search: &[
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
            ],
            sorts: &[
                (
                    "not_after",
                    "not_after",
                    "(EXTRACT(EPOCH FROM not_after))::bigint",
                    ValueKind::Timestamp,
                ),
                ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
            ],
            default_sort: "not_after",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "certificates",
            "organization_id = $1 AND not_after <= $2",
            &[
                TenantBind::Uuid(org_id.as_uuid()),
                TenantBind::Timestamp(timestamp_value(cutoff)?),
            ],
            spec,
            query,
        )
        .await?;
        let keys = ids
            .iter()
            .map(|id| page_uuid(id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows_for_keys(
            &mut self.tx,
            "certificates",
            CERT_COLUMNS,
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((id, cert_from_row(row)?));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        sqlx::query(
            r#"INSERT INTO audit_events (id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
        )
        .bind(event.id().as_uuid())
        .bind(event.organization_id().map(|o| o.as_uuid()))
        .bind(event.actor_account_id().map(|a| a.as_uuid()))
        .bind(event.subject_id())
        .bind(event.action())
        .bind(event.outcome().as_str())
        .bind(event.metadata())
        .bind(timestamp_value(event.occurred_at())?)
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

const CERT_COLUMNS: &str = "id, organization_id, name, domains, serial, fingerprint_sha256, \
                            issuer, pem, source, not_before, not_after, created_at, updated_at";

fn cert_from_row(row: sqlx::postgres::PgRow) -> Result<Certificate, StoreError> {
    let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let domains: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let serial: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let fingerprint: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let issuer: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let pem: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let source: String = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let not_before: OffsetDateTime = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
    let not_after: OffsetDateTime = row.try_get(10).map_err(|_| StoreError::Corrupt)?;
    let created: OffsetDateTime = row.try_get(11).map_err(|_| StoreError::Corrupt)?;
    let updated: OffsetDateTime = row.try_get(12).map_err(|_| StoreError::Corrupt)?;
    Ok(Certificate::restore(
        CertificateId::from_uuid(id),
        OrganizationId::from_uuid(org),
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
