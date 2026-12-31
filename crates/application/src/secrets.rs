//! Infrastructure secrets, immutable versions, rollback, machine grants,
//! and rotation schedule use cases.

use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Environment, EnvironmentId,
    IdentityGrant, IdentityGrantId, InfraSecret, InfraSecretId, MachineIdentityId, OpaqueRecord,
    OrganizationId, Project, ProjectId, RotationSchedule, RotationScheduleId, Seconds,
    SecretVersion, SecretVersionId, TokenScope,
};

use crate::error::ApplicationError;
use crate::ports::{
    Clock, EnvelopeValidatorPort, GrantVerifierPort, IdGenerator, IdentityUnitOfWorkFactory,
    SecretsUnitOfWorkFactory,
};

const MAX_SECRET_ENVELOPE_BYTES: usize = 256 * 1024;

/// Creates an infrastructure secrets project under `org_id`.
pub async fn create_project(
    factory: &dyn SecretsUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    name: DisplayName,
) -> Result<ProjectId, ApplicationError> {
    let now = clock.now();
    let id = ProjectId::from_uuid(ids.next_uuid());
    let project = Project::create(id, org_id, name, now);
    let mut uow = factory.begin().await?;
    uow.put_project(&project).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(id.as_uuid().to_string()),
        "secrets.project_created",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(id)
}

/// Creates a deployment environment inside `project_id`.
pub async fn create_environment(
    factory: &dyn SecretsUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    project_id: ProjectId,
    name: DisplayName,
) -> Result<EnvironmentId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let _proj = uow
        .get_project(project_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let id = EnvironmentId::from_uuid(ids.next_uuid());
    let env = Environment::create(id, project_id, name, now);
    uow.put_environment(&env).await?;
    uow.commit().await?;
    Ok(id)
}

/// Creates a secret or publishes a new immutable encrypted version.
#[allow(clippy::too_many_arguments)]
pub async fn publish_secret_version(
    factory: &dyn SecretsUnitOfWorkFactory,
    validator: &dyn EnvelopeValidatorPort,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    environment_id: EnvironmentId,
    name: DisplayName,
    envelope: Vec<u8>,
    wrapped_version_key: Vec<u8>,
) -> Result<(InfraSecretId, u32), ApplicationError> {
    validator
        .validate_envelope(&envelope, MAX_SECRET_ENVELOPE_BYTES)
        .map_err(|_| ApplicationError::Crypto)?;
    let env_rec = OpaqueRecord::new(envelope)?;
    let key_rec = OpaqueRecord::new(wrapped_version_key)?;
    let now = clock.now();

    let mut uow = factory.begin().await?;
    let _env = uow
        .get_environment(environment_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;

    let (secret_id, version_num) = match uow
        .find_secret_by_name(environment_id, name.as_str())
        .await?
    {
        Some(mut existing) => {
            let next = existing.publish_next_version(now)?;
            uow.put_secret(&existing).await?;
            (existing.id(), next)
        }
        None => {
            let sid = InfraSecretId::from_uuid(ids.next_uuid());
            let secret = InfraSecret::create(sid, environment_id, name, now);
            uow.put_secret(&secret).await?;
            (sid, 1)
        }
    };

    let sv = SecretVersion::create(
        SecretVersionId::from_uuid(ids.next_uuid()),
        secret_id,
        version_num,
        env_rec,
        key_rec,
        now,
    )?;
    uow.put_secret_version(&sv).await?;
    uow.commit().await?;
    Ok((secret_id, version_num))
}

/// Rolls back `secret_id`'s current pointer to an existing immutable version.
pub async fn rollback_secret(
    factory: &dyn SecretsUnitOfWorkFactory,
    clock: &dyn Clock,
    secret_id: InfraSecretId,
    target_version: u32,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let mut secret = uow
        .get_secret(secret_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let _ver = uow
        .get_secret_version(secret_id, target_version)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    secret.rollback_to(target_version, now)?;
    uow.put_secret(&secret).await?;
    uow.commit().await?;
    Ok(())
}

/// Grants a machine identity scoped, expiring access to `environment_id`.
#[allow(clippy::too_many_arguments)]
pub async fn grant_machine_environment(
    secrets_factory: &dyn SecretsUnitOfWorkFactory,
    identity_factory: &dyn IdentityUnitOfWorkFactory,
    verifier: &dyn GrantVerifierPort,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    grantor_id: AccountId,
    grantor_signing_public_key: &[u8; 32],
    machine_identity_id: MachineIdentityId,
    environment_id: EnvironmentId,
    payload: Vec<u8>,
    signature: [u8; 64],
    ttl: Seconds,
) -> Result<IdentityGrantId, ApplicationError> {
    verifier
        .verify_key_grant(
            grantor_signing_public_key,
            grantor_id.as_uuid().as_bytes(),
            &payload,
            &signature,
        )
        .map_err(|_| ApplicationError::Crypto)?;

    let now = clock.now();
    let expires_at = now
        .checked_add(ttl)
        .ok_or(kagivault_domain::DomainError::TimestampOverflow)?;

    let mut id_uow = identity_factory.begin().await?;
    let machine = id_uow
        .get_machine_identity(machine_identity_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if machine.is_revoked() {
        return Err(ApplicationError::Forbidden);
    }
    drop(id_uow);

    let mut uow = secrets_factory.begin().await?;
    let _env = uow
        .get_environment(environment_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let id = IdentityGrantId::from_uuid(ids.next_uuid());
    let grant = IdentityGrant::issue(
        id,
        machine_identity_id,
        environment_id,
        OpaqueRecord::new(payload)?,
        signature,
        grantor_id,
        expires_at,
        now,
    )?;
    uow.put_identity_grant(&grant).await?;
    uow.commit().await?;
    Ok(id)
}

/// Reads current encrypted secret versions for `environment_id` on behalf of
/// an authenticated, non-revoked machine identity with `ReadSecrets` scope
/// and an active `IdentityGrant`.
pub async fn read_environment_secrets_for_machine(
    secrets_factory: &dyn SecretsUnitOfWorkFactory,
    identity_factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    machine_identity_id: MachineIdentityId,
    environment_id: EnvironmentId,
) -> Result<Vec<(InfraSecret, SecretVersion)>, ApplicationError> {
    let now = clock.now();
    let mut id_uow = identity_factory.begin().await?;
    let mut machine = id_uow
        .get_machine_identity(machine_identity_id)
        .await?
        .ok_or(ApplicationError::Unauthorized)?;
    if machine.is_revoked()
        || !machine.scopes().contains(&TokenScope::ReadSecrets)
        || machine.token().is_none_or(|t| now >= t.expires_at())
    {
        return Err(ApplicationError::Forbidden);
    }
    machine.record_token_use(now)?;
    id_uow.put_machine_identity(&machine).await?;
    id_uow.commit().await?;

    let mut uow = secrets_factory.begin().await?;
    let grant = uow
        .get_identity_grant(machine_identity_id, environment_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if !grant.is_usable(now) {
        return Err(ApplicationError::NotFound);
    }

    let secrets = uow.list_secrets(environment_id).await?;
    let mut out = Vec::with_capacity(secrets.len());
    for secret in secrets {
        if let Some(ver) = uow
            .get_secret_version(secret.id(), secret.current_version())
            .await?
        {
            out.push((secret, ver));
        }
    }
    Ok(out)
}

/// Sets or updates a rotation schedule for `secret_id`.
pub async fn set_rotation_schedule(
    factory: &dyn SecretsUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    secret_id: InfraSecretId,
    interval: Seconds,
) -> Result<RotationScheduleId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let _sec = uow
        .get_secret(secret_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let id = RotationScheduleId::from_uuid(ids.next_uuid());
    let sched = RotationSchedule::new(id, secret_id, interval, now)?;
    uow.put_rotation_schedule(&sched).await?;
    uow.commit().await?;
    Ok(id)
}
