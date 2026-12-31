//! PostgreSQL adapter for `SecretsUnitOfWorkFactory` and `SecretsUnitOfWork`.

use async_trait::async_trait;
use sqlx::Row as _;
use kagivault_application::StoreError;
use kagivault_application::ports::{SecretsUnitOfWork, SecretsUnitOfWorkFactory};
use kagivault_domain::{
    AuditEvent, DisplayName, Environment, EnvironmentId, IdentityGrant, IdentityGrantId,
    InfraSecret, InfraSecretId, MachineIdentityId, OpaqueRecord, OrganizationId, Project,
    ProjectId, RotationSchedule, SecretVersion, SecretVersionId,
};
use sqlx::{Postgres, Transaction};

use crate::{PgStore, map_error, opt_timestamp_value, timestamp_from, timestamp_value};

impl PgStore {
    /// Deletes all Infrastructure Secrets rows. Used by contract tests.
    pub async fn clear_secrets(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_error)?;
        sqlx::query!("DELETE FROM rotation_schedules")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM identity_grants")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM secret_versions")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM infra_secrets")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM secret_environments")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM secret_projects")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        tx.commit().await.map_err(map_error)
    }
}

#[async_trait]
impl SecretsUnitOfWorkFactory for PgStore {
    async fn begin(&self) -> Result<Box<dyn SecretsUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(PostgresSecretsUow { tx }))
    }
}

struct PostgresSecretsUow {
    tx: Transaction<'static, Postgres>,
}

#[async_trait]
impl SecretsUnitOfWork for PostgresSecretsUow {
    async fn get_project(&mut self, id: ProjectId) -> Result<Option<Project>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, created_at FROM secret_projects WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Project::create(
                ProjectId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_project(&mut self, project: &Project) -> Result<(), StoreError> {
        let id = project.id().as_uuid();
        let org = project.organization_id().as_uuid();
        let name = project.name().as_str();
        let created = timestamp_value(project.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE secret_projects SET name = $1 WHERE id = $2"#,
            name,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO secret_projects (id, organization_id, name, created_at) VALUES ($1, $2, $3, $4)"#,
                id,
                org,
                name,
                created
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_environment(
        &mut self,
        id: EnvironmentId,
    ) -> Result<Option<Environment>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, project_id, name, created_at FROM secret_environments WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Environment::create(
                EnvironmentId::from_uuid(r.id),
                ProjectId::from_uuid(r.project_id),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_environment(&mut self, env: &Environment) -> Result<(), StoreError> {
        let id = env.id().as_uuid();
        let pid = env.project_id().as_uuid();
        let name = env.name().as_str();
        let created = timestamp_value(env.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE secret_environments SET name = $1 WHERE id = $2"#,
            name,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO secret_environments (id, project_id, name, created_at) VALUES ($1, $2, $3, $4)"#,
                id,
                pid,
                name,
                created
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_secret(&mut self, id: InfraSecretId) -> Result<Option<InfraSecret>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at
               FROM infra_secrets WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(InfraSecret::restore(
                InfraSecretId::from_uuid(r.id),
                EnvironmentId::from_uuid(r.environment_id),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.current_version).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.latest_version).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
                timestamp_from(r.updated_at),
            ))
        })
        .transpose()
    }

    async fn find_secret_by_name(
        &mut self,
        environment_id: EnvironmentId,
        name: &str,
    ) -> Result<Option<InfraSecret>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at
               FROM infra_secrets WHERE environment_id = $1 AND name = $2"#,
            environment_id.as_uuid(),
            name
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(InfraSecret::restore(
                InfraSecretId::from_uuid(r.id),
                EnvironmentId::from_uuid(r.environment_id),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.current_version).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.latest_version).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
                timestamp_from(r.updated_at),
            ))
        })
        .transpose()
    }

    async fn list_secrets(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<InfraSecret>, StoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at
               FROM infra_secrets WHERE environment_id = $1"#,
            environment_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(InfraSecret::restore(
                    InfraSecretId::from_uuid(r.id),
                    EnvironmentId::from_uuid(r.environment_id),
                    DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(r.current_version).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(r.latest_version).map_err(|_| StoreError::Corrupt)?,
                    timestamp_from(r.created_at),
                    timestamp_from(r.updated_at),
                ))
            })
            .collect()
    }

    async fn put_secret(&mut self, secret: &InfraSecret) -> Result<(), StoreError> {
        let id = secret.id().as_uuid();
        let env = secret.environment_id().as_uuid();
        let name = secret.name().as_str();
        let cur = i32::try_from(secret.current_version()).map_err(|_| StoreError::Corrupt)?;
        let lat = i32::try_from(secret.latest_version()).map_err(|_| StoreError::Corrupt)?;
        let created = timestamp_value(secret.created_at())?;
        let updated = timestamp_value(secret.updated_at())?;

        let res = sqlx::query!(
            r#"UPDATE infra_secrets SET current_version = $1, latest_version = $2, updated_at = $3 WHERE id = $4"#,
            cur,
            lat,
            updated,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO infra_secrets (id, environment_id, name, current_version, latest_version, created_at, updated_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
                id,
                env,
                name,
                cur,
                lat,
                created,
                updated
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_secret_version(
        &mut self,
        secret_id: InfraSecretId,
        version: u32,
    ) -> Result<Option<SecretVersion>, StoreError> {
        let ver = i32::try_from(version).map_err(|_| StoreError::Corrupt)?;
        let row = sqlx::query!(
            r#"SELECT id, secret_id, version, envelope, wrapped_version_key, created_at
               FROM secret_versions WHERE secret_id = $1 AND version = $2"#,
            secret_id.as_uuid(),
            ver
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            SecretVersion::create(
                SecretVersionId::from_uuid(r.id),
                InfraSecretId::from_uuid(r.secret_id),
                u32::try_from(r.version).map_err(|_| StoreError::Corrupt)?,
                OpaqueRecord::new(r.envelope).map_err(|_| StoreError::Corrupt)?,
                OpaqueRecord::new(r.wrapped_version_key).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn put_secret_version(&mut self, sv: &SecretVersion) -> Result<(), StoreError> {
        let id = sv.id().as_uuid();
        let sid = sv.secret_id().as_uuid();
        let ver = i32::try_from(sv.version()).map_err(|_| StoreError::Corrupt)?;
        let env = sv.envelope().as_bytes();
        let key = sv.wrapped_version_key().as_bytes();
        let created = timestamp_value(sv.created_at())?;
        sqlx::query!(
            r#"INSERT INTO secret_versions (id, secret_id, version, envelope, wrapped_version_key, created_at)
               VALUES ($1, $2, $3, $4, $5, $6)"#,
            id,
            sid,
            ver,
            env,
            key,
            created
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn get_identity_grant(
        &mut self,
        machine_identity_id: MachineIdentityId,
        environment_id: EnvironmentId,
    ) -> Result<Option<IdentityGrant>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, machine_identity_id, environment_id, payload, signature, expires_at, revoked_at, created_at
               FROM identity_grants WHERE machine_identity_id = $1 AND environment_id = $2"#,
            machine_identity_id.as_uuid(),
            environment_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut grant = row
            .map(|r| {
                let sig: [u8; 64] = r
                    .signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| StoreError::Corrupt)?;
                Ok(IdentityGrant::restore(
                    IdentityGrantId::from_uuid(r.id),
                    MachineIdentityId::from_uuid(r.machine_identity_id),
                    EnvironmentId::from_uuid(r.environment_id),
                    OpaqueRecord::new(r.payload).map_err(|_| StoreError::Corrupt)?,
                    sig,
                    kagivault_domain::AccountId::from_uuid(r.id),
                    timestamp_from(r.expires_at),
                    r.revoked_at.map(timestamp_from),
                    timestamp_from(r.created_at),
                ))
            })
            .transpose()?;
        if let Some(g) = grant.as_mut() {
            let signer_row =
                sqlx::query("SELECT signer_account_id FROM identity_grants WHERE id = $1")
                    .bind(g.id().as_uuid())
                    .fetch_optional(&mut *self.tx)
                    .await
                    .map_err(map_error)?;
            if let Some(row) = signer_row {
                let signer: Option<uuid::Uuid> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
                if let Some(uid) = signer {
                    g.restore_signer(kagivault_domain::AccountId::from_uuid(uid));
                }
            }
        }
        Ok(grant)
    }

    async fn put_identity_grant(&mut self, grant: &IdentityGrant) -> Result<(), StoreError> {
        let id = grant.id().as_uuid();
        let mid = grant.machine_identity_id().as_uuid();
        let eid = grant.environment_id().as_uuid();
        let payload = grant.payload().as_bytes();
        let sig = grant.signature().as_slice();
        let exp = timestamp_value(grant.expires_at())?;
        let rev = opt_timestamp_value(grant.revoked_at())?;
        let created = timestamp_value(grant.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE identity_grants SET payload = $1, signature = $2, expires_at = $3, revoked_at = $4 WHERE id = $5"#,
            payload,
            sig,
            exp,
            rev,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO identity_grants (id, machine_identity_id, environment_id, payload, signature, expires_at, revoked_at, created_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
                id,
                mid,
                eid,
                payload,
                sig,
                exp,
                rev,
                created
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        let signer = grant.signer_account_id().as_uuid();
        sqlx::query("UPDATE identity_grants SET signer_account_id = $1 WHERE id = $2")
            .bind(signer)
            .bind(id)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn put_rotation_schedule(&mut self, sched: &RotationSchedule) -> Result<(), StoreError> {
        let id = sched.id.as_uuid();
        let sid = sched.secret_id.as_uuid();
        let interval = i64::try_from(sched.interval.as_secs()).map_err(|_| StoreError::Corrupt)?;
        let next = timestamp_value(sched.next_rotation_at)?;
        let last = opt_timestamp_value(sched.last_rotated_at)?;

        let res = sqlx::query!(
            r#"UPDATE rotation_schedules SET interval_secs = $1, next_rotation_at = $2, last_rotated_at = $3
               WHERE secret_id = $4"#,
            interval,
            next,
            last,
            sid
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO rotation_schedules (id, secret_id, interval_secs, next_rotation_at, last_rotated_at)
                   VALUES ($1, $2, $3, $4, $5)"#,
                id,
                sid,
                interval,
                next,
                last
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        let id = event.id().as_uuid();
        let org = event.organization_id().map(|o| o.as_uuid());
        let actor = event.actor_account_id().map(|a| a.as_uuid());
        let subj = event.subject_id();
        let action = event.action();
        let outcome = event.outcome().as_str();
        let meta = event.metadata();
        let occurred = timestamp_value(event.occurred_at())?;
        sqlx::query!(
            r#"INSERT INTO audit_events (id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
            id,
            org,
            actor,
            subj,
            action,
            outcome,
            meta,
            occurred
        )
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
