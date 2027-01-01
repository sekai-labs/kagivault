//! Infrastructure secrets, immutable versions, rollback, machine grants,
//! environment permissions, and rotation schedule use cases.

use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Environment,
    EnvironmentAccessGrant, EnvironmentId, IdentityGrant, IdentityGrantId, InfraSecret,
    InfraSecretId, MachineIdentityId, OpaqueRecord, OrgAction, OrganizationId, Project, ProjectId,
    RotationSchedule, RotationScheduleId, Seconds, SecretVersion, SecretVersionId, TokenScope,
};

use crate::error::ApplicationError;
use crate::organization::require_org_action;
use crate::ports::{
    Clock, EnvelopeValidatorPort, GrantVerifierPort, IdGenerator, IdentityUnitOfWorkFactory,
    OrganizationUnitOfWorkFactory, SecretsUnitOfWork, SecretsUnitOfWorkFactory,
};

const MAX_SECRET_ENVELOPE_BYTES: usize = 256 * 1024;

async fn org_of_environment(
    uow: &mut dyn SecretsUnitOfWork,
    environment_id: EnvironmentId,
) -> Result<(Environment, OrganizationId), ApplicationError> {
    let env = uow
        .get_environment(environment_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let project = uow
        .get_project(env.project_id())
        .await?
        .ok_or(ApplicationError::NotFound)?;
    Ok((env, project.organization_id()))
}

async fn org_of_project(
    uow: &mut dyn SecretsUnitOfWork,
    project_id: ProjectId,
) -> Result<(Project, OrganizationId), ApplicationError> {
    let project = uow
        .get_project(project_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let org_id = project.organization_id();
    Ok((project, org_id))
}

async fn authorize_environment(
    uow: &mut dyn SecretsUnitOfWork,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
    write: bool,
) -> Result<(Environment, OrganizationId), ApplicationError> {
    let (env, org_id) = org_of_environment(uow, environment_id).await?;
    let member =
        require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    if member.role().is_admin() {
        return Ok((env, org_id));
    }
    let access = uow
        .get_environment_access(environment_id, principal)
        .await?
        .filter(EnvironmentAccessGrant::is_active)
        .ok_or(ApplicationError::NotFound)?;
    if write {
        if !access.can_write {
            return Err(ApplicationError::Forbidden);
        }
    } else if !access.can_read && !access.can_write {
        return Err(ApplicationError::Forbidden);
    }
    Ok((env, org_id))
}

async fn org_of_secret(
    uow: &mut dyn SecretsUnitOfWork,
    secret_id: InfraSecretId,
) -> Result<(InfraSecret, EnvironmentId, OrganizationId), ApplicationError> {
    let secret = uow
        .get_secret(secret_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let environment_id = secret.environment_id();
    let (_env, org_id) = org_of_environment(uow, environment_id).await?;
    Ok((secret, environment_id, org_id))
}

/// Creates an infrastructure secrets project under `org_id`.
#[allow(clippy::too_many_arguments)]
pub async fn create_project(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    name: DisplayName,
) -> Result<ProjectId, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ManageSecrets).await?;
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
#[allow(clippy::too_many_arguments)]
pub async fn create_environment(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    project_id: ProjectId,
    name: DisplayName,
) -> Result<EnvironmentId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let (_proj, org_id) = org_of_project(&mut *uow, project_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ManageSecrets).await?;
    let id = EnvironmentId::from_uuid(ids.next_uuid());
    let env = Environment::create(id, project_id, name, now);
    uow.put_environment(&env).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(id.as_uuid().to_string()),
        "secrets.environment_created",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(id)
}

/// Creates a secret or publishes a new immutable encrypted version.
#[allow(clippy::too_many_arguments)]
pub async fn publish_secret_version(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    validator: &dyn EnvelopeValidatorPort,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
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
    let (_env, org_id) =
        authorize_environment(&mut *uow, org_factory, principal, environment_id, true).await?;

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
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(secret_id.as_uuid().to_string()),
        "secrets.version_published",
        AuditOutcome::Success,
        format!("version={version_num}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok((secret_id, version_num))
}

/// Rolls back `secret_id`'s current pointer to an existing immutable version.
#[allow(clippy::too_many_arguments)]
pub async fn rollback_secret(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    secret_id: InfraSecretId,
    target_version: u32,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let (mut secret, env_id, org_id) = org_of_secret(&mut *uow, secret_id).await?;
    authorize_environment(&mut *uow, org_factory, principal, env_id, true).await?;
    let _ver = uow
        .get_secret_version(secret_id, target_version)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    secret.rollback_to(target_version, now)?;
    uow.put_secret(&secret).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(secret_id.as_uuid().to_string()),
        "secrets.version_rolled_back",
        AuditOutcome::Success,
        format!("version={target_version}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Lists projects in an organization.
pub async fn list_projects(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<Project>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_projects_by_org(org_id).await?)
}

/// Lists one page of projects in an organization.
pub async fn list_projects_page(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Project>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_projects_by_org_page(org_id, query).await?)
}

/// Lists one page of environments in a project.
pub async fn list_environments_page(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    project_id: ProjectId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Environment>, ApplicationError> {
    let org_id = {
        let mut uow = factory.begin().await?;
        org_of_project(&mut *uow, project_id).await?.1
    };
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow
        .list_environments_by_project_page(project_id, query)
        .await?)
}

/// Lists one page of the current encrypted secret pointers in an environment.
pub async fn list_environment_secrets_page(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<InfraSecret>, ApplicationError> {
    {
        let mut uow = factory.begin().await?;
        authorize_environment(&mut *uow, org_factory, principal, environment_id, false).await?;
    }
    let mut uow = factory.begin().await?;
    Ok(uow.list_secrets_page(environment_id, query).await?)
}

/// Lists one page of immutable encrypted versions of a secret.
pub async fn list_secret_versions_page(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    secret_id: InfraSecretId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<SecretVersion>, ApplicationError> {
    let env_id = {
        let mut uow = factory.begin().await?;
        org_of_secret(&mut *uow, secret_id).await?.1
    };
    {
        let mut uow = factory.begin().await?;
        authorize_environment(&mut *uow, org_factory, principal, env_id, false).await?;
    }
    let mut uow = factory.begin().await?;
    Ok(uow.list_secret_versions_page(secret_id, query).await?)
}

/// Lists environments in a project.
pub async fn list_environments(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    project_id: ProjectId,
) -> Result<Vec<Environment>, ApplicationError> {
    let mut uow = factory.begin().await?;
    let (_project, org_id) = org_of_project(&mut *uow, project_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_environments_by_project(project_id).await?)
}

/// Lists the current encrypted secret pointers in an environment.
pub async fn list_environment_secrets(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
) -> Result<Vec<InfraSecret>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_environment(&mut *uow, org_factory, principal, environment_id, false).await?;
    Ok(uow.list_secrets(environment_id).await?)
}

/// Lists immutable encrypted versions of a secret.
pub async fn list_secret_versions(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    secret_id: InfraSecretId,
) -> Result<Vec<SecretVersion>, ApplicationError> {
    let mut uow = factory.begin().await?;
    let (_secret, env_id, _org) = org_of_secret(&mut *uow, secret_id).await?;
    authorize_environment(&mut *uow, org_factory, principal, env_id, false).await?;
    Ok(uow.list_secret_versions(secret_id).await?)
}

/// Grants or updates a member's permission on an environment.
#[allow(clippy::too_many_arguments)]
pub async fn set_environment_access(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    environment_id: EnvironmentId,
    account_id: AccountId,
    can_read: bool,
    can_write: bool,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ManageSecrets).await?;
    require_org_action(org_factory, account_id, org_id, OrgAction::ViewOrganization).await?;
    let mut grant = uow
        .get_environment_access(environment_id, account_id)
        .await?
        .unwrap_or(EnvironmentAccessGrant {
            environment_id,
            account_id,
            can_read,
            can_write,
            granted_at: now,
            revoked_at: None,
        });
    grant.can_read = can_read;
    grant.can_write = can_write;
    grant.granted_at = now;
    grant.revoked_at = None;
    // A writer must also be able to read the environment.
    if can_write {
        grant.can_read = true;
    }
    uow.put_environment_access(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(environment_id.as_uuid().to_string()),
        "secrets.environment_access_granted",
        AuditOutcome::Success,
        format!(
            "account={account_id:?} read={} write={}",
            grant.can_read, grant.can_write
        ),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Revokes a member's environment permission.
#[allow(clippy::too_many_arguments)]
pub async fn revoke_environment_access(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    environment_id: EnvironmentId,
    account_id: AccountId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ManageSecrets).await?;
    let mut grant = uow
        .get_environment_access(environment_id, account_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    grant.revoke(now);
    uow.put_environment_access(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(environment_id.as_uuid().to_string()),
        "secrets.environment_access_revoked",
        AuditOutcome::Success,
        format!("account={account_id:?}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Lists environment permissions.
pub async fn list_environment_access(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
) -> Result<Vec<EnvironmentAccessGrant>, ApplicationError> {
    let mut uow = factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow
        .list_environment_access_for_environment(environment_id)
        .await?)
}

/// Lists one page of environment permissions.
pub async fn list_environment_access_page(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<EnvironmentAccessGrant>, ApplicationError> {
    let org_id = {
        let mut uow = factory.begin().await?;
        org_of_environment(&mut *uow, environment_id).await?.1
    };
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow
        .list_environment_access_for_environment_page(environment_id, query)
        .await?)
}

/// Grants a machine identity scoped, expiring access to `environment_id`.
#[allow(clippy::too_many_arguments)]
pub async fn grant_machine_environment(
    secrets_factory: &dyn SecretsUnitOfWorkFactory,
    identity_factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    verifier: &dyn GrantVerifierPort,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    grantor_signing_public_key: &[u8; 32],
    machine_identity_id: MachineIdentityId,
    environment_id: EnvironmentId,
    payload: Vec<u8>,
    signature: [u8; 64],
    ttl: Seconds,
) -> Result<IdentityGrantId, ApplicationError> {
    let now = clock.now();
    let expires_at = now
        .checked_add(ttl)
        .ok_or(kagivault_domain::DomainError::TimestampOverflow)?;

    let machine = {
        let mut id_uow = identity_factory.begin().await?;
        let machine = id_uow
            .get_machine_identity(machine_identity_id)
            .await?
            .ok_or(ApplicationError::NotFound)?;
        if machine.is_revoked() {
            return Err(ApplicationError::Forbidden);
        }
        machine
    };

    let mut uow = secrets_factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    if machine.organization_id() != org_id {
        return Err(ApplicationError::NotFound);
    }
    require_org_action(org_factory, principal, org_id, OrgAction::ManageSecrets).await?;

    verifier
        .verify_key_grant(
            grantor_signing_public_key,
            principal.as_uuid().as_bytes(),
            &payload,
            &signature,
        )
        .map_err(|_| ApplicationError::Crypto)?;

    let id = IdentityGrantId::from_uuid(ids.next_uuid());
    let grant = IdentityGrant::issue(
        id,
        machine_identity_id,
        environment_id,
        OpaqueRecord::new(payload)?,
        signature,
        principal,
        expires_at,
        now,
    )?;
    uow.put_identity_grant(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(machine_identity_id.as_uuid().to_string()),
        "secrets.machine_environment_granted",
        AuditOutcome::Success,
        format!("environment={environment_id:?}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(id)
}

/// Revokes a machine identity environment grant.
#[allow(clippy::too_many_arguments)]
pub async fn revoke_machine_environment(
    secrets_factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    machine_identity_id: MachineIdentityId,
    environment_id: EnvironmentId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = secrets_factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ManageSecrets).await?;
    let mut grant = uow
        .get_identity_grant(machine_identity_id, environment_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    grant.revoke(now);
    uow.put_identity_grant(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(machine_identity_id.as_uuid().to_string()),
        "secrets.machine_environment_revoked",
        AuditOutcome::Success,
        format!("environment={environment_id:?}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Lists machine-identity grants for an environment.
pub async fn list_machine_environment_grants(
    secrets_factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
) -> Result<Vec<IdentityGrant>, ApplicationError> {
    let mut uow = secrets_factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow
        .list_identity_grants_for_environment(environment_id)
        .await?)
}

/// Lists one page of machine-identity grants for an environment.
pub async fn list_machine_environment_grants_page(
    secrets_factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    environment_id: EnvironmentId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<IdentityGrant>, ApplicationError> {
    let org_id = {
        let mut uow = secrets_factory.begin().await?;
        org_of_environment(&mut *uow, environment_id).await?.1
    };
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = secrets_factory.begin().await?;
    Ok(uow
        .list_identity_grants_for_environment_page(environment_id, query)
        .await?)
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
) -> Result<Vec<(InfraSecret, SecretVersion, IdentityGrant)>, ApplicationError> {
    let now = clock.now();
    let machine = {
        let mut id_uow = identity_factory.begin().await?;
        let mut machine = id_uow
            .get_machine_identity(machine_identity_id)
            .await?
            .ok_or(ApplicationError::Unauthorized)?;
        if machine.is_revoked()
            || !machine.scopes().contains(&TokenScope::ReadSecrets)
            || !machine.token_valid(now)
        {
            return Err(ApplicationError::Unauthorized);
        }
        machine.record_token_use(now)?;
        id_uow.put_machine_identity(&machine).await?;
        id_uow.commit().await?;
        machine
    };

    let mut uow = secrets_factory.begin().await?;
    let (_env, org_id) = org_of_environment(&mut *uow, environment_id).await?;
    if machine.organization_id() != org_id {
        return Err(ApplicationError::NotFound);
    }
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
            out.push((secret, ver, grant.clone()));
        }
    }
    Ok(out)
}

/// Sets or updates a rotation schedule for `secret_id`.
#[allow(clippy::too_many_arguments)]
pub async fn set_rotation_schedule(
    factory: &dyn SecretsUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    secret_id: InfraSecretId,
    interval: Seconds,
) -> Result<RotationScheduleId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let (_secret, env_id, org_id) = org_of_secret(&mut *uow, secret_id).await?;
    authorize_environment(&mut *uow, org_factory, principal, env_id, true).await?;
    let id = RotationScheduleId::from_uuid(ids.next_uuid());
    let sched = RotationSchedule::new(id, secret_id, interval, now)?;
    uow.put_rotation_schedule(&sched).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(secret_id.as_uuid().to_string()),
        "secrets.rotation_scheduled",
        AuditOutcome::Success,
        format!("interval={}", interval.as_secs()),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(id)
}
