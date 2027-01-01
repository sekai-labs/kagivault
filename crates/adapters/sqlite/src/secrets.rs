//! SQLite adapter for `SecretsUnitOfWorkFactory` and `SecretsUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{
    Dialect, ListQuery, Page, PageSpec, SearchCol, ValueKind, finish_rows,
};
use kagivault_application::ports::{SecretsUnitOfWork, SecretsUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, AuditEvent, DisplayName, Environment, EnvironmentAccessGrant, EnvironmentId,
    IdentityGrant, IdentityGrantId, InfraSecret, InfraSecretId, MachineIdentityId, OpaqueRecord,
    OrganizationId, Project, ProjectId, RotationSchedule, SecretVersion, SecretVersionId,
};
use sqlx::{Row as _, Sqlite, Transaction};

use crate::paging::{
    fetch_page_rows, fetch_rows_in, order_by_key, page_ids, page_sql, tenant_uuid, uuid_keys,
};
use crate::{SqliteStore, map_error, timestamp_parse, timestamp_text, uuid_from};

const PROJECTS_PAGE: PageSpec<'static> = PageSpec {
    search: &[SearchCol {
        expr: "name",
        hex_uuid: false,
    }],
    sorts: &[
        ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
        (
            "created_at",
            "created_at",
            "unixepoch(created_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "name",
    default_desc: false,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

const ENVIRONMENTS_PAGE: PageSpec<'static> = PageSpec {
    search: &[SearchCol {
        expr: "name",
        hex_uuid: false,
    }],
    sorts: &[
        ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
        (
            "created_at",
            "created_at",
            "unixepoch(created_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "name",
    default_desc: false,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

const SECRETS_PAGE: PageSpec<'static> = PageSpec {
    search: &[SearchCol {
        expr: "name",
        hex_uuid: false,
    }],
    sorts: &[
        ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
        (
            "updated_at",
            "updated_at",
            "unixepoch(updated_at)",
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
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

const SECRET_VERSIONS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        ("version", "version", "version", ValueKind::Int),
        (
            "created_at",
            "created_at",
            "unixepoch(created_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "version",
    default_desc: false,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

const ENV_ACCESS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        (
            "granted_at",
            "granted_at",
            "unixepoch(granted_at)",
            ValueKind::Timestamp,
        ),
        (
            "account_id",
            "account_id",
            "LOWER(HEX(account_id))",
            ValueKind::Uuid,
        ),
    ],
    default_sort: "granted_at",
    default_desc: false,
    id: ("account_id", "LOWER(HEX(account_id))", ValueKind::Uuid),
};

const IDENTITY_GRANTS_PAGE: PageSpec<'static> = PageSpec {
    search: &[
        SearchCol {
            expr: "HEX(machine_identity_id)",
            hex_uuid: true,
        },
        SearchCol {
            expr: "HEX(signer_account_id)",
            hex_uuid: true,
        },
    ],
    sorts: &[
        (
            "created_at",
            "created_at",
            "unixepoch(created_at)",
            ValueKind::Timestamp,
        ),
        (
            "expires_at",
            "expires_at",
            "unixepoch(expires_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "created_at",
    default_desc: false,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

impl SqliteStore {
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
impl SecretsUnitOfWorkFactory for SqliteStore {
    async fn begin(&self) -> Result<Box<dyn SecretsUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(SqliteSecretsUow { tx }))
    }
}

struct SqliteSecretsUow {
    tx: Transaction<'static, Sqlite>,
}

#[async_trait]
impl SecretsUnitOfWork for SqliteSecretsUow {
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
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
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
        let created = timestamp_text(Some(project.created_at()))?.ok_or(StoreError::Corrupt)?;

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
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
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
        let created = timestamp_text(Some(env.created_at()))?.ok_or(StoreError::Corrupt)?;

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
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(Some(&r.updated_at))?.ok_or(StoreError::Corrupt)?,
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
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(Some(&r.updated_at))?.ok_or(StoreError::Corrupt)?,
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
                    timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                    timestamp_parse(Some(&r.updated_at))?.ok_or(StoreError::Corrupt)?,
                ))
            })
            .collect()
    }

    async fn list_secrets_page(
        &mut self,
        env_id: EnvironmentId,
        query: &ListQuery,
    ) -> Result<Page<InfraSecret>, StoreError> {
        let plan = SECRETS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM infra_secrets WHERE environment_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(env_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, environment_id, name, current_version, latest_version, created_at, updated_at",
            "infra_secrets",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let secret = secret_from_row(row)?;
            hydrated.push((secret.id().as_uuid(), secret));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_secret(&mut self, secret: &InfraSecret) -> Result<(), StoreError> {
        let id = secret.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let env = secret.environment_id().as_uuid();
        let env = env.as_bytes().as_slice();
        let name = secret.name().as_str();
        let cur = i64::from(secret.current_version());
        let lat = i64::from(secret.latest_version());
        let created = timestamp_text(Some(secret.created_at()))?.ok_or(StoreError::Corrupt)?;
        let updated = timestamp_text(Some(secret.updated_at()))?.ok_or(StoreError::Corrupt)?;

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
        let ver = i64::from(version);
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
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn put_secret_version(&mut self, sv: &SecretVersion) -> Result<(), StoreError> {
        let id = sv.id().as_uuid();
        let sid = sv.secret_id().as_uuid();
        let ver = i64::from(sv.version());
        let env = sv.envelope().as_bytes();
        let key = sv.wrapped_version_key().as_bytes();
        let created = timestamp_text(Some(sv.created_at()))?.ok_or(StoreError::Corrupt)?;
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
                    timestamp_parse(Some(&r.expires_at))?.ok_or(StoreError::Corrupt)?,
                    timestamp_parse(r.revoked_at.as_deref())?,
                    timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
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
        let exp = timestamp_text(Some(grant.expires_at()))?.ok_or(StoreError::Corrupt)?;
        let rev = timestamp_text(grant.revoked_at())?;
        let created = timestamp_text(Some(grant.created_at()))?.ok_or(StoreError::Corrupt)?;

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

    async fn list_environment_access_for_environment_page(
        &mut self,
        env_id: EnvironmentId,
        query: &ListQuery,
    ) -> Result<Page<EnvironmentAccessGrant>, StoreError> {
        let plan = ENV_ACCESS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM environment_access WHERE environment_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(env_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let account_ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "environment_id, account_id, can_read, can_write, granted_at, revoked_at",
            "environment_access",
            "account_id",
            " AND environment_id = ?",
            uuid_keys(&account_ids),
            vec![tenant_uuid(env_id.as_uuid())],
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let grant = env_access_from_row(row)?;
            hydrated.push((grant.account_id.as_uuid(), grant));
        }
        let items = order_by_key(&account_ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_rotation_schedule(&mut self, sched: &RotationSchedule) -> Result<(), StoreError> {
        let id = sched.id.as_uuid();
        let id = id.as_bytes().as_slice();
        let sid = sched.secret_id.as_uuid();
        let sid = sid.as_bytes().as_slice();
        let interval = i64::try_from(sched.interval.as_secs()).map_err(|_| StoreError::Corrupt)?;
        let next = timestamp_text(Some(sched.next_rotation_at))?.ok_or(StoreError::Corrupt)?;
        let last = timestamp_text(sched.last_rotated_at)?;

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
        let occurred = timestamp_text(Some(event.occurred_at()))?.ok_or(StoreError::Corrupt)?;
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

    async fn list_identity_grants_for_environment_page(
        &mut self,
        env_id: EnvironmentId,
        query: &ListQuery,
    ) -> Result<Page<IdentityGrant>, StoreError> {
        let plan = IDENTITY_GRANTS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM identity_grants WHERE environment_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(env_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, machine_identity_id, environment_id, payload, signature, expires_at, \
             revoked_at, created_at, signer_account_id",
            "identity_grants",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let grant = identity_grant_from_row(row)?;
            hydrated.push((grant.id().as_uuid(), grant));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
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
        let plan = PROJECTS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM secret_projects WHERE organization_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(org_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, organization_id, name, created_at",
            "secret_projects",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let project = project_from_row(row)?;
            hydrated.push((project.id().as_uuid(), project));
        }
        let items = order_by_key(&ids, hydrated);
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
        let plan = ENVIRONMENTS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM secret_environments WHERE project_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(project_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, project_id, name, created_at",
            "secret_environments",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let env = environment_from_row(row)?;
            hydrated.push((env.id().as_uuid(), env));
        }
        let items = order_by_key(&ids, hydrated);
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
            let version: i64 = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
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
        let plan = SECRET_VERSIONS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM secret_versions WHERE secret_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(secret_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, secret_id, version, envelope, wrapped_version_key, created_at",
            "secret_versions",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let version = secret_version_from_row(row)?;
            hydrated.push((version.id().as_uuid(), version));
        }
        let items = order_by_key(&ids, hydrated);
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
        let can_read = i64::from(grant.can_read);
        let can_write = i64::from(grant.can_write);
        let granted = timestamp_text(Some(grant.granted_at))?.ok_or(StoreError::Corrupt)?;
        let revoked = timestamp_text(grant.revoked_at)?;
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

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn project_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Project, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    Ok(Project::create(
        ProjectId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn environment_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Environment, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let project: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    Ok(Environment::create(
        EnvironmentId::from_uuid(uuid_from(&id)?),
        ProjectId::from_uuid(uuid_from(&project)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn secret_from_row(row: sqlx::sqlite::SqliteRow) -> Result<InfraSecret, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let environment: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let current_version: i64 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let latest_version: i64 = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let updated: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    Ok(InfraSecret::restore(
        InfraSecretId::from_uuid(uuid_from(&id)?),
        EnvironmentId::from_uuid(uuid_from(&environment)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(current_version).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(latest_version).map_err(|_| StoreError::Corrupt)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&updated))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn secret_version_from_row(row: sqlx::sqlite::SqliteRow) -> Result<SecretVersion, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let secret: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let version: i64 = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let envelope: Vec<u8> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let wrapped_version_key: Vec<u8> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    SecretVersion::create(
        SecretVersionId::from_uuid(uuid_from(&id)?),
        InfraSecretId::from_uuid(uuid_from(&secret)?),
        u32::try_from(version).map_err(|_| StoreError::Corrupt)?,
        OpaqueRecord::new(envelope).map_err(|_| StoreError::Corrupt)?,
        OpaqueRecord::new(wrapped_version_key).map_err(|_| StoreError::Corrupt)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
    )
    .map_err(|_| StoreError::Corrupt)
}

fn identity_grant_from_row(row: sqlx::sqlite::SqliteRow) -> Result<IdentityGrant, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let machine: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let environment: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let payload: Vec<u8> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let signature: Vec<u8> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let expires: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<String> = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let signer: Option<Vec<u8>> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Corrupt)?;
    let machine = MachineIdentityId::from_uuid(uuid_from(&machine)?);
    let mut grant = IdentityGrant::restore(
        IdentityGrantId::from_uuid(uuid_from(&id)?),
        machine,
        EnvironmentId::from_uuid(uuid_from(&environment)?),
        OpaqueRecord::new(payload).map_err(|_| StoreError::Corrupt)?,
        signature,
        AccountId::from_uuid(machine.as_uuid()),
        timestamp_parse(Some(&expires))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(revoked.as_deref())?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
    );
    if let Some(bytes) = signer {
        grant.restore_signer(AccountId::from_uuid(uuid_from(&bytes)?));
    }
    Ok(grant)
}

fn env_access_from_row(row: sqlx::sqlite::SqliteRow) -> Result<EnvironmentAccessGrant, StoreError> {
    let env: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let acct: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let can_read: i64 = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let can_write: i64 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let granted: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<String> = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    Ok(EnvironmentAccessGrant {
        environment_id: EnvironmentId::from_uuid(uuid_from(&env)?),
        account_id: AccountId::from_uuid(uuid_from(&acct)?),
        can_read: can_read != 0,
        can_write: can_write != 0,
        granted_at: timestamp_parse(Some(&granted))?.ok_or(StoreError::Corrupt)?,
        revoked_at: timestamp_parse(revoked.as_deref())?,
    })
}
