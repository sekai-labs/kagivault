//! PostgreSQL adapter for `SecretsUnitOfWorkFactory` and `SecretsUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{ListQuery, Page, PageSpec, SearchCol, ValueKind};
use kagivault_application::ports::{SecretsUnitOfWork, SecretsUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, AuditEvent, DisplayName, Environment, EnvironmentAccessGrant, EnvironmentId,
    IdentityGrant, IdentityGrantId, InfraSecret, InfraSecretId, MachineIdentityId, OpaqueRecord,
    OrganizationId, Project, ProjectId, RotationSchedule, SecretVersion, SecretVersionId,
};
use sqlx::{Postgres, Row as _, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::paging::{TenantBind, in_page_order, page_ids, page_uuid, rows_for_keys};
use crate::{PgStore, map_error, opt_timestamp_value, timestamp_from, timestamp_value};

impl PgStore {
    /// Deletes all Infrastructure Secrets rows. Used by contract tests.
    pub async fn clear_secrets(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_error)?;
        sqlx::query!("DELETE FROM rotation_schedules")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query("DELETE FROM environment_access")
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

    async fn list_secrets_page(
        &mut self,
        env_id: EnvironmentId,
        query: &ListQuery,
    ) -> Result<Page<InfraSecret>, StoreError> {
        let spec = PageSpec {
            search: &[SearchCol {
                expr: "name",
                hex_uuid: false,
            }],
            sorts: &[
                ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
                (
                    "updated_at",
                    "updated_at",
                    "(EXTRACT(EPOCH FROM updated_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "current_version",
                    "current_version",
                    "current_version",
                    ValueKind::Int,
                ),
            ],
            default_sort: "name",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "infra_secrets",
            "environment_id = $1",
            &[TenantBind::Uuid(env_id.as_uuid())],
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
            "infra_secrets",
            "id, environment_id, name, current_version, latest_version, created_at, updated_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let env: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let current: i32 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let latest: i32 = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let updated: OffsetDateTime = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                InfraSecret::restore(
                    InfraSecretId::from_uuid(id),
                    EnvironmentId::from_uuid(env),
                    DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(current).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(latest).map_err(|_| StoreError::Corrupt)?,
                    timestamp_from(created),
                    timestamp_from(updated),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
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
                    AccountId::from_uuid(machine_identity_id.as_uuid()),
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
                let signer: Option<Uuid> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
                if let Some(id) = signer {
                    g.restore_signer(AccountId::from_uuid(id));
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
        sqlx::query("UPDATE identity_grants SET signer_account_id = $1 WHERE id = $2")
            .bind(grant.signer_account_id().as_uuid())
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

    async fn list_identity_grants_for_environment(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        let rows = sqlx::query(
            "SELECT machine_identity_id FROM identity_grants WHERE environment_id = $1",
        )
        .bind(environment_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let m: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(g) = self
                .get_identity_grant(MachineIdentityId::from_uuid(m), environment_id)
                .await?
            {
                out.push(g);
            }
        }
        Ok(out)
    }

    async fn list_identity_grants_for_environment_page(
        &mut self,
        env_id: EnvironmentId,
        query: &ListQuery,
    ) -> Result<Page<IdentityGrant>, StoreError> {
        let spec = PageSpec {
            search: &[
                SearchCol {
                    expr: "REPLACE(machine_identity_id::text, '-', '')",
                    hex_uuid: true,
                },
                SearchCol {
                    expr: "REPLACE(signer_account_id::text, '-', '')",
                    hex_uuid: true,
                },
            ],
            sorts: &[
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "expires_at",
                    "expires_at",
                    "(EXTRACT(EPOCH FROM expires_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "created_at",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "identity_grants",
            "environment_id = $1",
            &[TenantBind::Uuid(env_id.as_uuid())],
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
            "identity_grants",
            "id, machine_identity_id, environment_id, payload, signature, expires_at, revoked_at, \
             created_at, signer_account_id",
            "id",
            Some(("environment_id = $2", TenantBind::Uuid(env_id.as_uuid()))),
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let machine: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let env: Uuid = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let payload: Vec<u8> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let signature: Vec<u8> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let expires: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let revoked: Option<OffsetDateTime> =
                row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let signer: Option<Uuid> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            let signature: [u8; 64] = signature
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt)?;
            let mut grant = IdentityGrant::restore(
                IdentityGrantId::from_uuid(id),
                MachineIdentityId::from_uuid(machine),
                EnvironmentId::from_uuid(env),
                OpaqueRecord::new(payload).map_err(|_| StoreError::Corrupt)?,
                signature,
                AccountId::from_uuid(machine),
                timestamp_from(expires),
                revoked.map(timestamp_from),
                timestamp_from(created),
            );
            if let Some(signer) = signer {
                grant.restore_signer(AccountId::from_uuid(signer));
            }
            hydrated.push((id, grant));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_identity_grants_for_machine(
        &mut self,
        machine_identity_id: MachineIdentityId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        let rows = sqlx::query(
            "SELECT environment_id FROM identity_grants WHERE machine_identity_id = $1",
        )
        .bind(machine_identity_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let e: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(g) = self
                .get_identity_grant(machine_identity_id, EnvironmentId::from_uuid(e))
                .await?
            {
                out.push(g);
            }
        }
        Ok(out)
    }

    async fn list_projects_by_org(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Project>, StoreError> {
        let rows = sqlx::query("SELECT id FROM secret_projects WHERE organization_id = $1")
            .bind(org_id.as_uuid())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(p) = self.get_project(ProjectId::from_uuid(id)).await? {
                out.push(p);
            }
        }
        Ok(out)
    }

    async fn list_projects_by_org_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Project>, StoreError> {
        let spec = PageSpec {
            search: &[SearchCol {
                expr: "name",
                hex_uuid: false,
            }],
            sorts: &[
                ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "name",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "secret_projects",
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
            "secret_projects",
            "id, organization_id, name, created_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                Project::create(
                    ProjectId::from_uuid(id),
                    OrganizationId::from_uuid(org),
                    DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
                    timestamp_from(created),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_environments_by_project(
        &mut self,
        project_id: ProjectId,
    ) -> Result<Vec<Environment>, StoreError> {
        let rows = sqlx::query("SELECT id FROM secret_environments WHERE project_id = $1")
            .bind(project_id.as_uuid())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(e) = self.get_environment(EnvironmentId::from_uuid(id)).await? {
                out.push(e);
            }
        }
        Ok(out)
    }

    async fn list_environments_by_project_page(
        &mut self,
        project_id: ProjectId,
        query: &ListQuery,
    ) -> Result<Page<Environment>, StoreError> {
        let spec = PageSpec {
            search: &[SearchCol {
                expr: "name",
                hex_uuid: false,
            }],
            sorts: &[
                ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "name",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "secret_environments",
            "project_id = $1",
            &[TenantBind::Uuid(project_id.as_uuid())],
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
            "secret_environments",
            "id, project_id, name, created_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let project: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                Environment::create(
                    EnvironmentId::from_uuid(id),
                    ProjectId::from_uuid(project),
                    DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
                    timestamp_from(created),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_secret_versions(
        &mut self,
        secret_id: InfraSecretId,
    ) -> Result<Vec<SecretVersion>, StoreError> {
        let rows = sqlx::query(
            "SELECT version FROM secret_versions WHERE secret_id = $1 ORDER BY version ASC",
        )
        .bind(secret_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let version: i32 = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let version = u32::try_from(version).map_err(|_| StoreError::Corrupt)?;
            if let Some(v) = self.get_secret_version(secret_id, version).await? {
                out.push(v);
            }
        }
        Ok(out)
    }

    async fn list_secret_versions_page(
        &mut self,
        secret_id: InfraSecretId,
        query: &ListQuery,
    ) -> Result<Page<SecretVersion>, StoreError> {
        let spec = PageSpec {
            search: &[],
            sorts: &[
                ("version", "version", "version", ValueKind::Int),
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "version",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "secret_versions",
            "secret_id = $1",
            &[TenantBind::Uuid(secret_id.as_uuid())],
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
            "secret_versions",
            "id, secret_id, version, envelope, wrapped_version_key, created_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let owner: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let version: i32 = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let envelope: Vec<u8> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let key: Vec<u8> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                SecretVersion::create(
                    SecretVersionId::from_uuid(id),
                    InfraSecretId::from_uuid(owner),
                    u32::try_from(version).map_err(|_| StoreError::Corrupt)?,
                    OpaqueRecord::new(envelope).map_err(|_| StoreError::Corrupt)?,
                    OpaqueRecord::new(key).map_err(|_| StoreError::Corrupt)?,
                    timestamp_from(created),
                )
                .map_err(|_| StoreError::Corrupt)?,
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn get_environment_access(
        &mut self,
        environment_id: EnvironmentId,
        account_id: AccountId,
    ) -> Result<Option<EnvironmentAccessGrant>, StoreError> {
        let row = sqlx::query(
            r#"SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at
               FROM environment_access WHERE environment_id = $1 AND account_id = $2"#,
        )
        .bind(environment_id.as_uuid())
        .bind(account_id.as_uuid())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(env_access_from_row).transpose()
    }

    async fn put_environment_access(
        &mut self,
        grant: &EnvironmentAccessGrant,
    ) -> Result<(), StoreError> {
        let granted = timestamp_value(grant.granted_at)?;
        let revoked = opt_timestamp_value(grant.revoked_at)?;
        sqlx::query(
            r#"INSERT INTO environment_access (environment_id, account_id, can_read, can_write, granted_at, revoked_at)
               VALUES ($1, $2, $3, $4, $5, $6)
               ON CONFLICT (environment_id, account_id) DO UPDATE SET
                 can_read = EXCLUDED.can_read,
                 can_write = EXCLUDED.can_write,
                 granted_at = EXCLUDED.granted_at,
                 revoked_at = EXCLUDED.revoked_at"#,
        )
        .bind(grant.environment_id.as_uuid())
        .bind(grant.account_id.as_uuid())
        .bind(grant.can_read)
        .bind(grant.can_write)
        .bind(granted)
        .bind(revoked)
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn list_environment_access_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at
               FROM environment_access WHERE account_id = $1"#,
        )
        .bind(account_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(env_access_from_row).collect()
    }

    async fn list_environment_access_for_environment(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at
               FROM environment_access WHERE environment_id = $1"#,
        )
        .bind(environment_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(env_access_from_row).collect()
    }

    async fn list_environment_access_for_environment_page(
        &mut self,
        env_id: EnvironmentId,
        query: &ListQuery,
    ) -> Result<Page<EnvironmentAccessGrant>, StoreError> {
        let spec = PageSpec {
            search: &[],
            sorts: &[
                (
                    "granted_at",
                    "granted_at",
                    "(EXTRACT(EPOCH FROM granted_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "account_id",
                    "account_id",
                    "account_id::text",
                    ValueKind::Uuid,
                ),
            ],
            default_sort: "granted_at",
            default_desc: false,
            id: ("account_id", "account_id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "environment_access",
            "environment_id = $1",
            &[TenantBind::Uuid(env_id.as_uuid())],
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
            "environment_access",
            "environment_id, account_id, can_read, can_write, granted_at, revoked_at",
            "account_id",
            Some(("environment_id = $2", TenantBind::Uuid(env_id.as_uuid()))),
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let account: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((account, env_access_from_row(row)?));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn env_access_from_row(row: sqlx::postgres::PgRow) -> Result<EnvironmentAccessGrant, StoreError> {
    let env: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let acct: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let can_read: bool = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let can_write: bool = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let granted: OffsetDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<OffsetDateTime> = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    Ok(EnvironmentAccessGrant {
        environment_id: EnvironmentId::from_uuid(env),
        account_id: AccountId::from_uuid(acct),
        can_read,
        can_write,
        granted_at: timestamp_from(granted),
        revoked_at: revoked.map(timestamp_from),
    })
}
