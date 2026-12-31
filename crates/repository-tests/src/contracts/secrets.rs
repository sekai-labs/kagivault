//! Behavioral contract for Infrastructure Secrets persistence.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::ports::SecretsUnitOfWorkFactory;
use kagivault_application::testing::MemorySecretsStore;
use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Environment, EnvironmentId,
    IdentityGrant, IdentityGrantId, InfraSecret, InfraSecretId, MachineIdentityId, OpaqueRecord,
    OrganizationId, Project, ProjectId, RotationSchedule, Seconds, SecretVersion, SecretVersionId,
    Timestamp,
};
use uuid::Uuid;

use super::identity::ContractError;

/// A persistence backend under the Infrastructure Secrets contract.
#[async_trait]
pub trait SecretsBackend: SecretsUnitOfWorkFactory {
    /// Removes all Secrets state so the next case starts clean.
    async fn reset_secrets(&self) -> Result<(), StoreError>;
}

#[async_trait]
impl SecretsBackend for MemorySecretsStore {
    async fn reset_secrets(&self) -> Result<(), StoreError> {
        self.reset();
        Ok(())
    }
}

fn ensure(cond: bool, msg: &'static str) -> Result<(), ContractError> {
    if cond {
        Ok(())
    } else {
        Err(ContractError::Assertion(msg))
    }
}

fn u(v: u128) -> Uuid {
    Uuid::from_u128(v)
}

const T0: Timestamp = Timestamp::from_secs(3_000);
const T1: Timestamp = Timestamp::from_secs(3_600);

/// Runs every Infrastructure Secrets contract case against `backend`.
pub async fn run_secrets_contract<B: SecretsBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    project_environment_secret_versions_round_trip(backend).await?;
    identity_grant_rotation_schedule_and_audit(backend).await?;
    Ok(())
}

async fn project_environment_secret_versions_round_trip<B: SecretsBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_secrets().await?;
    let org_id = OrganizationId::from_uuid(u(2_001));
    let proj_id = ProjectId::from_uuid(u(2_002));
    let env_id = EnvironmentId::from_uuid(u(2_003));
    let secret_id = InfraSecretId::from_uuid(u(2_004));
    let ver1_id = SecretVersionId::from_uuid(u(2_005));
    let ver1_dup_id = SecretVersionId::from_uuid(u(2_006));

    let project = Project::create(proj_id, org_id, DisplayName::parse("api")?, T0);
    let env = Environment::create(env_id, proj_id, DisplayName::parse("prod")?, T0);
    let secret = InfraSecret::restore(
        secret_id,
        env_id,
        DisplayName::parse("DATABASE_URL")?,
        1,
        1,
        T0,
        T0,
    );
    let ver1 = SecretVersion::create(
        ver1_id,
        secret_id,
        1,
        OpaqueRecord::new(vec![20, 21])?,
        OpaqueRecord::new(vec![22, 23])?,
        T0,
    )?;
    let ver1_dup = SecretVersion::create(
        ver1_dup_id,
        secret_id,
        1,
        OpaqueRecord::new(vec![24, 25])?,
        OpaqueRecord::new(vec![26, 27])?,
        T0,
    )?;

    let mut uow = backend.begin().await?;
    uow.put_project(&project).await?;
    uow.put_environment(&env).await?;
    uow.put_secret(&secret).await?;
    uow.put_secret_version(&ver1).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.put_secret_version(&ver1_dup).await == Err(StoreError::Conflict),
        "duplicate secret version must conflict",
    )?;
    drop(uow);

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_project(proj_id).await?.as_ref() == Some(&project),
        "project get mismatch",
    )?;
    ensure(
        uow.get_environment(env_id).await?.as_ref() == Some(&env),
        "environment get mismatch",
    )?;
    ensure(
        uow.get_secret(secret_id).await?.as_ref() == Some(&secret),
        "secret get mismatch",
    )?;
    ensure(
        uow.find_secret_by_name(env_id, "DATABASE_URL")
            .await?
            .as_ref()
            == Some(&secret),
        "secret find by name mismatch",
    )?;
    ensure(
        uow.list_secrets(env_id).await? == vec![secret.clone()],
        "list secrets mismatch",
    )?;
    ensure(
        uow.get_secret_version(secret_id, 1).await?.as_ref() == Some(&ver1),
        "secret version get mismatch",
    )?;

    let updated_secret = InfraSecret::restore(
        secret_id,
        env_id,
        DisplayName::parse("DATABASE_URL")?,
        2,
        2,
        T0,
        T1,
    );
    uow.put_secret(&updated_secret).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_secret(secret_id)
            .await?
            .is_some_and(|s| s.current_version() == 2 && s.latest_version() == 2),
        "updated secret mismatch",
    )?;
    Ok(())
}

async fn identity_grant_rotation_schedule_and_audit<B: SecretsBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_secrets().await?;
    let org_id = OrganizationId::from_uuid(u(2_100));
    let proj_id = ProjectId::from_uuid(u(2_107));
    let mid = MachineIdentityId::from_uuid(u(2_101));
    let eid = EnvironmentId::from_uuid(u(2_102));
    let grant_id = IdentityGrantId::from_uuid(u(2_103));
    let secret_id = InfraSecretId::from_uuid(u(2_104));

    let project = Project::create(proj_id, org_id, DisplayName::parse("api")?, T0);
    let env = Environment::create(eid, proj_id, DisplayName::parse("prod")?, T0);
    let secret = InfraSecret::restore(secret_id, eid, DisplayName::parse("API_KEY")?, 1, 1, T0, T0);
    let grant = IdentityGrant::restore(
        grant_id,
        mid,
        eid,
        OpaqueRecord::new(vec![30, 31])?,
        [0xBB; 64],
        AccountId::from_uuid(u(2_107)),
        T1,
        None,
        T0,
    );
    let sched = RotationSchedule {
        id: u(2_105).into(),
        secret_id,
        interval: Seconds::from_secs(86_400),
        next_rotation_at: T1,
        last_rotated_at: None,
    };
    let audit = AuditEvent::record(
        AuditEventId::from_uuid(u(2_106)),
        None,
        None,
        None,
        "secrets.grant.put",
        AuditOutcome::Success,
        "ok",
        T0,
    );

    let mut uow = backend.begin().await?;
    uow.put_project(&project).await?;
    uow.put_environment(&env).await?;
    uow.put_secret(&secret).await?;
    uow.put_identity_grant(&grant).await?;
    uow.put_rotation_schedule(&sched).await?;
    uow.append_audit(&audit).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_identity_grant(mid, eid).await?.as_ref() == Some(&grant),
        "identity grant get mismatch",
    )?;

    let revoked_grant = IdentityGrant::restore(
        grant_id,
        mid,
        eid,
        OpaqueRecord::new(vec![30, 31])?,
        [0xBB; 64],
        AccountId::from_uuid(u(2_107)),
        T1,
        Some(T1),
        T0,
    );
    let updated_sched = RotationSchedule {
        id: u(2_105).into(),
        secret_id,
        interval: Seconds::from_secs(43_200),
        next_rotation_at: T1,
        last_rotated_at: Some(T0),
    };
    uow.put_identity_grant(&revoked_grant).await?;
    uow.put_rotation_schedule(&updated_sched).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_identity_grant(mid, eid)
            .await?
            .is_some_and(|g| g.revoked_at() == Some(T1)),
        "revoked identity grant mismatch",
    )?;
    Ok(())
}
