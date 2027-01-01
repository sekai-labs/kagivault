//! MySQL adapter for `SecretsUnitOfWorkFactory` and `SecretsUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{
    ListQuery, Page, PageSpec, SearchCol, SqlValue, ValueKind,
};
use kagivault_application::ports::{SecretsUnitOfWork, SecretsUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, AuditEvent, DisplayName, Environment, EnvironmentAccessGrant, EnvironmentId,
    IdentityGrant, IdentityGrantId, InfraSecret, InfraSecretId, MachineIdentityId, OpaqueRecord,
    OrganizationId, Project, ProjectId, RotationSchedule, SecretVersion, SecretVersionId,
};
use sqlx::{MySql, Row as _, Transaction};
use time::PrimitiveDateTime;

use crate::{
    MySqlStore, map_error, opt_timestamp_value, paging::KeyKind, paging::NO_SEARCH,
    paging::fetch_in, paging::fetch_page, paging::hydrate_page, timestamp_from, timestamp_value,
    uuid_from,
};

const NAME_SEARCH: &[SearchCol] = &[SearchCol {
    expr: "name",
    hex_uuid: false,
}];

const NAME_CREATED_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("name", "name", "LOWER(name)", ValueKind::Text),
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const SECRET_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("name", "name", "LOWER(name)", ValueKind::Text),
    (
        "updated_at",
        "updated_at",
        "CAST(UNIX_TIMESTAMP(updated_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    (
        "current_version",
        "current_version",
        "current_version",
        ValueKind::Int,
    ),
];

const SECRET_VERSION_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("version", "version", "version", ValueKind::Int),
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const ENVIRONMENT_ACCESS_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "granted_at",
        "granted_at",
        "CAST(UNIX_TIMESTAMP(granted_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    (
        "account_id",
        "account_id",
        "LOWER(HEX(account_id))",
        ValueKind::Uuid,
    ),
];

const IDENTITY_GRANT_SEARCH: &[SearchCol] = &[
    SearchCol {
        expr: "LOWER(HEX(machine_identity_id))",
        hex_uuid: true,
    },
    SearchCol {
        expr: "LOWER(HEX(signer_account_id))",
        hex_uuid: true,
    },
];

const IDENTITY_GRANT_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    (
        "expires_at",
        "expires_at",
        "CAST(UNIX_TIMESTAMP(expires_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

impl MySqlStore {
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
impl SecretsUnitOfWorkFactory for MySqlStore {
    async fn begin(&self) -> Result<Box<dyn SecretsUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(MySqlSecretsUow { tx }))
    }
}

struct MySqlSecretsUow {
    tx: Transaction<'static, MySql>,
}

#[async_trait]
impl SecretsUnitOfWork for MySqlSecretsUow {
    async fn get_project(&mut self, id: ProjectId) -> Result<Option<Project>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, created_at FROM secret_projects WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Project::create(
                ProjectId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_project(&mut self, project: &Project) -> Result<(), StoreError> {
        let id = project.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let org = project.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let name = project.name().as_str();
        let created = timestamp_value(project.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE secret_projects SET name = ? WHERE id = ?"#,
            name,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO secret_projects (id, organization_id, name, created_at) VALUES (?, ?, ?, ?)"#,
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
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, project_id, name, created_at FROM secret_environments WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Environment::create(
                EnvironmentId::from_uuid(uuid_from(&r.id)?),
                ProjectId::from_uuid(uuid_from(&r.project_id)?),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_environment(&mut self, env: &Environment) -> Result<(), StoreError> {
        let id = env.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let pid = env.project_id().as_uuid();
        let pid = pid.as_bytes().as_slice();
        let name = env.name().as_str();
        let created = timestamp_value(env.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE secret_environments SET name = ? WHERE id = ?"#,
            name,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO secret_environments (id, project_id, name, created_at) VALUES (?, ?, ?, ?)"#,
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
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at
               FROM infra_secrets WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(InfraSecret::restore(
                InfraSecretId::from_uuid(uuid_from(&r.id)?),
                EnvironmentId::from_uuid(uuid_from(&r.environment_id)?),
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
        let u = environment_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at
               FROM infra_secrets WHERE environment_id = ? AND name = ?"#,
            u.as_bytes().as_slice(),
            name
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(InfraSecret::restore(
                InfraSecretId::from_uuid(uuid_from(&r.id)?),
                EnvironmentId::from_uuid(uuid_from(&r.environment_id)?),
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
        let u = environment_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at
               FROM infra_secrets WHERE environment_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(InfraSecret::restore(
                    InfraSecretId::from_uuid(uuid_from(&r.id)?),
                    EnvironmentId::from_uuid(uuid_from(&r.environment_id)?),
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
            search: NAME_SEARCH,
            sorts: SECRET_SORTS,
            default_sort: "name",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let environment = env_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM infra_secrets WHERE environment_id = ?",
            &[SqlValue::Uuid(environment.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, environment_id, name, current_version, latest_version, created_at, updated_at, \
             LOWER(HEX(id)) AS page_key FROM infra_secrets WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| secret_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn put_secret(&mut self, secret: &InfraSecret) -> Result<(), StoreError> {
        let id = secret.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let env = secret.environment_id().as_uuid();
        let env = env.as_bytes().as_slice();
        let name = secret.name().as_str();
        let cur = i32::try_from(secret.current_version()).map_err(|_| StoreError::Corrupt)?;
        let lat = i32::try_from(secret.latest_version()).map_err(|_| StoreError::Corrupt)?;
        let created = timestamp_value(secret.created_at())?;
        let updated = timestamp_value(secret.updated_at())?;

        let res = sqlx::query!(
            r#"UPDATE infra_secrets SET current_version = ?, latest_version = ?, updated_at = ? WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?)"#,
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
        let u = secret_id.as_uuid();
        let ver = i32::try_from(version).map_err(|_| StoreError::Corrupt)?;
        let row = sqlx::query!(
            r#"SELECT id, secret_id, version, envelope, wrapped_version_key, created_at
               FROM secret_versions WHERE secret_id = ? AND version = ?"#,
            u.as_bytes().as_slice(),
            ver
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            SecretVersion::create(
                SecretVersionId::from_uuid(uuid_from(&r.id)?),
                InfraSecretId::from_uuid(uuid_from(&r.secret_id)?),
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
               VALUES (?, ?, ?, ?, ?, ?)"#,
            id.as_bytes().as_slice(),
            sid.as_bytes().as_slice(),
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
        let mid = machine_identity_id.as_uuid();
        let eid = environment_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, machine_identity_id, environment_id, payload, signature, expires_at, revoked_at, created_at
               FROM identity_grants WHERE machine_identity_id = ? AND environment_id = ?"#,
            mid.as_bytes().as_slice(),
            eid.as_bytes().as_slice()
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
                    IdentityGrantId::from_uuid(uuid_from(&r.id)?),
                    MachineIdentityId::from_uuid(uuid_from(&r.machine_identity_id)?),
                    EnvironmentId::from_uuid(uuid_from(&r.environment_id)?),
                    OpaqueRecord::new(r.payload).map_err(|_| StoreError::Corrupt)?,
                    sig,
                    AccountId::from_uuid(mid),
                    timestamp_from(r.expires_at),
                    r.revoked_at.map(timestamp_from),
                    timestamp_from(r.created_at),
                ))
            })
            .transpose()?;
        if let Some(g) = grant.as_mut() {
            let signer_row =
                sqlx::query("SELECT signer_account_id FROM identity_grants WHERE id = ?")
                    .bind(g.id().as_uuid().as_bytes().as_slice())
                    .fetch_optional(&mut *self.tx)
                    .await
                    .map_err(map_error)?;
            if let Some(row) = signer_row {
                let signer: Option<Vec<u8>> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
                if let Some(bytes) = signer {
                    g.restore_signer(AccountId::from_uuid(uuid_from(&bytes)?));
                }
            }
        }
        Ok(grant)
    }

    async fn put_identity_grant(&mut self, grant: &IdentityGrant) -> Result<(), StoreError> {
        let id = grant.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let mid = grant.machine_identity_id().as_uuid();
        let mid = mid.as_bytes().as_slice();
        let eid = grant.environment_id().as_uuid();
        let eid = eid.as_bytes().as_slice();
        let payload = grant.payload().as_bytes();
        let sig = grant.signature().as_slice();
        let exp = timestamp_value(grant.expires_at())?;
        let rev = opt_timestamp_value(grant.revoked_at())?;
        let created = timestamp_value(grant.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE identity_grants SET payload = ?, signature = ?, expires_at = ?, revoked_at = ? WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        sqlx::query("UPDATE identity_grants SET signer_account_id = ? WHERE id = ?")
            .bind(signer.as_bytes().as_slice())
            .bind(id)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn put_rotation_schedule(&mut self, sched: &RotationSchedule) -> Result<(), StoreError> {
        let id = sched.id.as_uuid();
        let id = id.as_bytes().as_slice();
        let sid = sched.secret_id.as_uuid();
        let sid = sid.as_bytes().as_slice();
        let interval = i64::try_from(sched.interval.as_secs()).map_err(|_| StoreError::Corrupt)?;
        let next = timestamp_value(sched.next_rotation_at)?;
        let last = opt_timestamp_value(sched.last_rotated_at)?;

        let res = sqlx::query!(
            r#"UPDATE rotation_schedules SET interval_secs = ?, next_rotation_at = ?, last_rotated_at = ?
               WHERE secret_id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?)"#,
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
        let org = event
            .organization_id()
            .map(|o| o.as_uuid().as_bytes().to_vec());
        let actor = event
            .actor_account_id()
            .map(|a| a.as_uuid().as_bytes().to_vec());
        let subj = event.subject_id();
        let action = event.action();
        let outcome = event.outcome().as_str();
        let meta = event.metadata();
        let occurred = timestamp_value(event.occurred_at())?;
        sqlx::query!(
            r#"INSERT INTO audit_events (id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
            id.as_bytes().as_slice(),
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
        let env = environment_id.as_uuid();
        let rows =
            sqlx::query("SELECT machine_identity_id FROM identity_grants WHERE environment_id = ?")
                .bind(env.as_bytes().as_slice())
                .fetch_all(&mut *self.tx)
                .await
                .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let m: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(g) = self
                .get_identity_grant(MachineIdentityId::from_uuid(uuid_from(&m)?), environment_id)
                .await?
            {
                out.push(g);
            }
        }
        Ok(out)
    }

    async fn list_identity_grants_for_machine(
        &mut self,
        machine_identity_id: MachineIdentityId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        let mid = machine_identity_id.as_uuid();
        let rows =
            sqlx::query("SELECT environment_id FROM identity_grants WHERE machine_identity_id = ?")
                .bind(mid.as_bytes().as_slice())
                .fetch_all(&mut *self.tx)
                .await
                .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let e: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(g) = self
                .get_identity_grant(
                    machine_identity_id,
                    EnvironmentId::from_uuid(uuid_from(&e)?),
                )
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
            search: IDENTITY_GRANT_SEARCH,
            sorts: IDENTITY_GRANT_SORTS,
            default_sort: "created_at",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let environment = env_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM identity_grants WHERE environment_id = ?",
            &[SqlValue::Uuid(environment.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, machine_identity_id, environment_id, payload, signature, expires_at, \
             revoked_at, created_at, signer_account_id, LOWER(HEX(id)) AS page_key \
             FROM identity_grants WHERE environment_id = ? AND id IN",
            &[SqlValue::Uuid(environment.to_string())],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| grant_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_projects_by_org(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Project>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query("SELECT id FROM secret_projects WHERE organization_id = ?")
            .bind(org.as_bytes().as_slice())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(p) = self
                .get_project(ProjectId::from_uuid(uuid_from(&id)?))
                .await?
            {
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
            search: NAME_SEARCH,
            sorts: NAME_CREATED_SORTS,
            default_sort: "name",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM secret_projects WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, name, created_at, LOWER(HEX(id)) AS page_key \
             FROM secret_projects WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| project_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_environments_by_project(
        &mut self,
        project_id: ProjectId,
    ) -> Result<Vec<Environment>, StoreError> {
        let pid = project_id.as_uuid();
        let rows = sqlx::query("SELECT id FROM secret_environments WHERE project_id = ?")
            .bind(pid.as_bytes().as_slice())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(e) = self
                .get_environment(EnvironmentId::from_uuid(uuid_from(&id)?))
                .await?
            {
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
            search: NAME_SEARCH,
            sorts: NAME_CREATED_SORTS,
            default_sort: "name",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let project = project_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM secret_environments WHERE project_id = ?",
            &[SqlValue::Uuid(project.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, project_id, name, created_at, LOWER(HEX(id)) AS page_key \
             FROM secret_environments WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| environment_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_secret_versions(
        &mut self,
        secret_id: InfraSecretId,
    ) -> Result<Vec<SecretVersion>, StoreError> {
        let sid = secret_id.as_uuid();
        let rows = sqlx::query(
            "SELECT version FROM secret_versions WHERE secret_id = ? ORDER BY version ASC",
        )
        .bind(sid.as_bytes().as_slice())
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
            search: NO_SEARCH,
            sorts: SECRET_VERSION_SORTS,
            default_sort: "version",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let secret = secret_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM secret_versions WHERE secret_id = ?",
            &[SqlValue::Uuid(secret.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, secret_id, version, envelope, wrapped_version_key, created_at, \
             LOWER(HEX(id)) AS page_key FROM secret_versions WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| version_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn get_environment_access(
        &mut self,
        environment_id: EnvironmentId,
        account_id: AccountId,
    ) -> Result<Option<EnvironmentAccessGrant>, StoreError> {
        let env = environment_id.as_uuid();
        let acct = account_id.as_uuid();
        let row = sqlx::query(
            r#"SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at
               FROM environment_access WHERE environment_id = ? AND account_id = ?"#,
        )
        .bind(env.as_bytes().as_slice())
        .bind(acct.as_bytes().as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(env_access_from_row).transpose()
    }

    async fn put_environment_access(
        &mut self,
        grant: &EnvironmentAccessGrant,
    ) -> Result<(), StoreError> {
        let env = grant.environment_id.as_uuid();
        let acct = grant.account_id.as_uuid();
        let can_read = i8::from(grant.can_read);
        let can_write = i8::from(grant.can_write);
        let granted = timestamp_value(grant.granted_at)?;
        let revoked = opt_timestamp_value(grant.revoked_at)?;
        let exists = sqlx::query(
            "SELECT 1 FROM environment_access WHERE environment_id = ? AND account_id = ?",
        )
        .bind(env.as_bytes().as_slice())
        .bind(acct.as_bytes().as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?
        .is_some();
        if exists {
            sqlx::query(
                "UPDATE environment_access SET can_read = ?, can_write = ?, granted_at = ?, revoked_at = ? WHERE environment_id = ? AND account_id = ?",
            )
            .bind(can_read)
            .bind(can_write)
            .bind(granted)
            .bind(revoked)
            .bind(env.as_bytes().as_slice())
            .bind(acct.as_bytes().as_slice())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        } else {
            sqlx::query(
                "INSERT INTO environment_access (environment_id, account_id, can_read, can_write, granted_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(env.as_bytes().as_slice())
            .bind(acct.as_bytes().as_slice())
            .bind(can_read)
            .bind(can_write)
            .bind(granted)
            .bind(revoked)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn list_environment_access_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        let acct = account_id.as_uuid();
        let rows = sqlx::query(
            r#"SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at
               FROM environment_access WHERE account_id = ?"#,
        )
        .bind(acct.as_bytes().as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(env_access_from_row).collect()
    }

    async fn list_environment_access_for_environment(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        let env = environment_id.as_uuid();
        let rows = sqlx::query(
            r#"SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at
               FROM environment_access WHERE environment_id = ?"#,
        )
        .bind(env.as_bytes().as_slice())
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
            search: NO_SEARCH,
            sorts: ENVIRONMENT_ACCESS_SORTS,
            default_sort: "granted_at",
            default_desc: false,
            id: ("account_id", "LOWER(HEX(account_id))", ValueKind::Uuid),
        };
        let environment = env_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM environment_access WHERE environment_id = ?",
            &[SqlValue::Uuid(environment.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT environment_id, account_id, can_read, can_write, granted_at, revoked_at, \
             LOWER(HEX(account_id)) AS page_key FROM environment_access \
             WHERE environment_id = ? AND account_id IN",
            &[SqlValue::Uuid(environment.to_string())],
        )
        .await?;
        let items = hydrate_page(&ids, rows, env_access_from_row)?;
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn project_from_row(row: &sqlx::mysql::MySqlRow) -> Result<Project, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get("name").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    Ok(Project::create(
        ProjectId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        timestamp_from(created),
    ))
}

fn environment_from_row(row: &sqlx::mysql::MySqlRow) -> Result<Environment, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let project: Vec<u8> = row.try_get("project_id").map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get("name").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    Ok(Environment::create(
        EnvironmentId::from_uuid(uuid_from(&id)?),
        ProjectId::from_uuid(uuid_from(&project)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        timestamp_from(created),
    ))
}

fn secret_from_row(row: &sqlx::mysql::MySqlRow) -> Result<InfraSecret, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let env: Vec<u8> = row
        .try_get("environment_id")
        .map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get("name").map_err(|_| StoreError::Corrupt)?;
    let current: i32 = row
        .try_get("current_version")
        .map_err(|_| StoreError::Corrupt)?;
    let latest: i32 = row
        .try_get("latest_version")
        .map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    let updated: PrimitiveDateTime = row.try_get("updated_at").map_err(|_| StoreError::Corrupt)?;
    Ok(InfraSecret::restore(
        InfraSecretId::from_uuid(uuid_from(&id)?),
        EnvironmentId::from_uuid(uuid_from(&env)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(current).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(latest).map_err(|_| StoreError::Corrupt)?,
        timestamp_from(created),
        timestamp_from(updated),
    ))
}

fn version_from_row(row: &sqlx::mysql::MySqlRow) -> Result<SecretVersion, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let secret: Vec<u8> = row.try_get("secret_id").map_err(|_| StoreError::Corrupt)?;
    let version: i32 = row.try_get("version").map_err(|_| StoreError::Corrupt)?;
    let envelope: Vec<u8> = row.try_get("envelope").map_err(|_| StoreError::Corrupt)?;
    let key: Vec<u8> = row
        .try_get("wrapped_version_key")
        .map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    SecretVersion::create(
        SecretVersionId::from_uuid(uuid_from(&id)?),
        InfraSecretId::from_uuid(uuid_from(&secret)?),
        u32::try_from(version).map_err(|_| StoreError::Corrupt)?,
        OpaqueRecord::new(envelope).map_err(|_| StoreError::Corrupt)?,
        OpaqueRecord::new(key).map_err(|_| StoreError::Corrupt)?,
        timestamp_from(created),
    )
    .map_err(|_| StoreError::Corrupt)
}

fn grant_from_row(row: &sqlx::mysql::MySqlRow) -> Result<IdentityGrant, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let machine: Vec<u8> = row
        .try_get("machine_identity_id")
        .map_err(|_| StoreError::Corrupt)?;
    let env: Vec<u8> = row
        .try_get("environment_id")
        .map_err(|_| StoreError::Corrupt)?;
    let payload: Vec<u8> = row.try_get("payload").map_err(|_| StoreError::Corrupt)?;
    let signature: Vec<u8> = row.try_get("signature").map_err(|_| StoreError::Corrupt)?;
    let expires: PrimitiveDateTime = row.try_get("expires_at").map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<PrimitiveDateTime> =
        row.try_get("revoked_at").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    let signer: Option<Vec<u8>> = row
        .try_get("signer_account_id")
        .map_err(|_| StoreError::Corrupt)?;
    let machine = MachineIdentityId::from_uuid(uuid_from(&machine)?);
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Corrupt)?;
    let mut grant = IdentityGrant::restore(
        IdentityGrantId::from_uuid(uuid_from(&id)?),
        machine,
        EnvironmentId::from_uuid(uuid_from(&env)?),
        OpaqueRecord::new(payload).map_err(|_| StoreError::Corrupt)?,
        signature,
        AccountId::from_uuid(machine.as_uuid()),
        timestamp_from(expires),
        revoked.map(timestamp_from),
        timestamp_from(created),
    );
    if let Some(bytes) = signer {
        grant.restore_signer(AccountId::from_uuid(uuid_from(&bytes)?));
    }
    Ok(grant)
}

fn env_access_from_row(row: sqlx::mysql::MySqlRow) -> Result<EnvironmentAccessGrant, StoreError> {
    let env: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let acct: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let can_read: i8 = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let can_write: i8 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let granted: PrimitiveDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<PrimitiveDateTime> = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    Ok(EnvironmentAccessGrant {
        environment_id: EnvironmentId::from_uuid(uuid_from(&env)?),
        account_id: AccountId::from_uuid(uuid_from(&acct)?),
        can_read: can_read != 0,
        can_write: can_write != 0,
        granted_at: timestamp_from(granted),
        revoked_at: revoked.map(timestamp_from),
    })
}
