//! Certificate inventory and expiry alert use cases.

use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, Certificate, CertificateExpiry,
    CertificateId, CertificateSource, OrgAction, OrganizationId, Seconds, Timestamp,
};

use crate::error::ApplicationError;
use crate::organization::require_org_action;
use crate::ports::{
    CertificateUnitOfWorkFactory, Clock, IdGenerator, OrganizationUnitOfWorkFactory,
};

/// Default expiry alert threshold: 30 days.
pub const CERTIFICATE_ALERT_THRESHOLD_SECS: i64 = 30 * 86_400;

/// Registers a public certificate in the organization inventory.
#[allow(clippy::too_many_arguments)]
pub async fn add_certificate(
    factory: &dyn CertificateUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    name: String,
    domains: Vec<String>,
    serial: String,
    fingerprint_sha256: String,
    issuer: String,
    pem: String,
    source: CertificateSource,
    not_before: Timestamp,
    not_after: Timestamp,
) -> Result<CertificateId, ApplicationError> {
    require_org_action(
        org_factory,
        principal,
        org_id,
        OrgAction::ManageCertificates,
    )
    .await?;
    let now = clock.now();
    let id = CertificateId::from_uuid(ids.next_uuid());
    let cert = Certificate::create(
        id,
        org_id,
        name,
        domains,
        serial,
        fingerprint_sha256,
        issuer,
        pem,
        source,
        not_before,
        not_after,
        now,
    )?;
    let mut uow = factory.begin().await?;
    uow.put_certificate(&cert).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(id.as_uuid().to_string()),
        "certificate.store",
        AuditOutcome::Success,
        format!("source={}", source.as_str()),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(id)
}

/// Lists certificates visible to an organization member.
pub async fn list_certificates(
    factory: &dyn CertificateUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<Certificate>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_certificates(org_id).await?)
}

/// Lists one page of certificates visible to an organization member.
pub async fn list_certificates_page(
    factory: &dyn CertificateUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Certificate>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_certificates_page(org_id, query).await?)
}

/// Lists one page of certificates that are expiring soon or already expired.
pub async fn certificate_alerts_page(
    factory: &dyn CertificateUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    org_id: OrganizationId,
    threshold: Seconds,
    query: &crate::pagination::ListQuery,
) -> Result<
    crate::pagination::Page<(Certificate, crate::certificate::CertificateExpiry, i64)>,
    ApplicationError,
> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let now = clock.now();
    let cutoff = now.checked_add(threshold).ok_or(ApplicationError::Domain(
        kagivault_domain::DomainError::TimestampOverflow,
    ))?;
    let mut uow = factory.begin().await?;
    let page = uow
        .list_certificate_alerts_page(org_id, cutoff, query)
        .await?;
    let items = page
        .items
        .into_iter()
        .map(|cert| {
            let remaining = cert.seconds_until_expiry(now);
            let status = cert.expiry_status(now, threshold.as_secs() as i64);
            (cert, status, remaining)
        })
        .collect();
    Ok(crate::pagination::Page {
        items,
        next_cursor: page.next_cursor,
    })
}

/// Deletes a certificate from the inventory.
#[allow(clippy::too_many_arguments)]
pub async fn delete_certificate(
    factory: &dyn CertificateUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    certificate_id: CertificateId,
) -> Result<(), ApplicationError> {
    require_org_action(
        org_factory,
        principal,
        org_id,
        OrgAction::ManageCertificates,
    )
    .await?;
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let cert = uow
        .get_certificate(certificate_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if cert.organization_id() != org_id {
        return Err(ApplicationError::NotFound);
    }
    if !uow.delete_certificate(certificate_id).await? {
        return Err(ApplicationError::NotFound);
    }
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(certificate_id.as_uuid().to_string()),
        "certificate.delete",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Certificates that are expiring soon or already expired.
pub async fn certificate_alerts(
    factory: &dyn CertificateUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    org_id: OrganizationId,
    threshold: Seconds,
) -> Result<Vec<(Certificate, CertificateExpiry, i64)>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let certs = uow.list_certificates(org_id).await?;
    let mut alerts = Vec::new();
    for cert in certs {
        let remaining = cert.seconds_until_expiry(now);
        let status = cert.expiry_status(now, threshold.as_secs() as i64);
        if status != CertificateExpiry::Valid {
            alerts.push((cert, status, remaining));
        }
    }
    alerts.sort_by_key(|(_, _, remaining)| *remaining);
    Ok(alerts)
}
