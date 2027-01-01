//! SQLite adapter for `OrganizationUnitOfWorkFactory` and `OrganizationUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{
    Dialect, ListQuery, Page, PageSpec, SearchCol, SqlValue, ValueKind, finish_rows,
};
use kagivault_application::ports::{OrganizationUnitOfWork, OrganizationUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Email, Group, GroupId,
    GroupMember, Membership, MembershipId, MembershipStatus, OrgInvitation, OrgInvitationId,
    OrgPolicy, Organization, OrganizationId, OrganizationRole, OrganizationStatus, OutboxJob,
    OutboxJobId, OutboxJobState, PolicyId, PolicyKind, Seconds, SecretDigest, Timestamp,
};
use sqlx::{Row as _, Sqlite, Transaction};

use crate::paging::{
    fetch_page_rows, fetch_rows_in, order_by_key, page_ids, page_sql, tenant_uuid, uuid_keys,
};
use crate::{SqliteStore, digest_from, map_error, timestamp_parse, timestamp_text, uuid_from};

const MEMBERSHIPS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        (
            "created_at",
            "created_at",
            "unixepoch(created_at)",
            ValueKind::Timestamp,
        ),
        ("role", "LOWER(role)", "LOWER(role)", ValueKind::Text),
        ("status", "LOWER(status)", "LOWER(status)", ValueKind::Text),
    ],
    default_sort: "created_at",
    default_desc: false,
    id: ("account_id", "LOWER(HEX(account_id))", ValueKind::Uuid),
};

const ORGANIZATIONS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        ("name", "LOWER(o.name)", "LOWER(o.name)", ValueKind::Text),
        (
            "status",
            "LOWER(o.status)",
            "LOWER(o.status)",
            ValueKind::Text,
        ),
        (
            "created_at",
            "o.created_at",
            "unixepoch(o.created_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "name",
    default_desc: false,
    id: ("o.id", "LOWER(HEX(o.id))", ValueKind::Uuid),
};

const INVITATIONS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        ("email", "LOWER(email)", "LOWER(email)", ValueKind::Text),
        ("role", "LOWER(role)", "LOWER(role)", ValueKind::Text),
        (
            "expires_at",
            "expires_at",
            "unixepoch(expires_at)",
            ValueKind::Timestamp,
        ),
        (
            "created_at",
            "created_at",
            "unixepoch(created_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "email",
    default_desc: false,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

const GROUPS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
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

const POLICIES_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        ("kind", "LOWER(kind)", "LOWER(kind)", ValueKind::Text),
        (
            "updated_at",
            "updated_at",
            "unixepoch(updated_at)",
            ValueKind::Timestamp,
        ),
    ],
    default_sort: "kind",
    default_desc: false,
    id: ("LOWER(kind)", "LOWER(kind)", ValueKind::Text),
};

const AUDIT_PAGE: PageSpec<'static> = PageSpec {
    search: &[
        SearchCol {
            expr: "action",
            hex_uuid: false,
        },
        SearchCol {
            expr: "outcome",
            hex_uuid: false,
        },
        SearchCol {
            expr: "subject_id",
            hex_uuid: false,
        },
        SearchCol {
            expr: "HEX(actor_account_id)",
            hex_uuid: true,
        },
    ],
    sorts: &[
        (
            "occurred_at",
            "occurred_at",
            "unixepoch(occurred_at)",
            ValueKind::Timestamp,
        ),
        ("action", "LOWER(action)", "LOWER(action)", ValueKind::Text),
        (
            "outcome",
            "LOWER(outcome)",
            "LOWER(outcome)",
            ValueKind::Text,
        ),
    ],
    default_sort: "occurred_at",
    default_desc: true,
    id: ("seq", "seq", ValueKind::Int),
};

impl SqliteStore {
    /// Deletes all Organization, Audit, and Outbox rows. Used by contract tests.
    pub async fn clear_org(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_error)?;
        sqlx::query!("DELETE FROM outbox_jobs")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM audit_events")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM org_policies")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM org_invitations")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM group_members")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM groups")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM memberships")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM organizations")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        tx.commit().await.map_err(map_error)
    }
}

#[async_trait]
impl OrganizationUnitOfWorkFactory for SqliteStore {
    async fn begin(&self) -> Result<Box<dyn OrganizationUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(SqliteOrgUow { tx }))
    }
}

struct SqliteOrgUow {
    tx: Transaction<'static, Sqlite>,
}

#[async_trait]
impl OrganizationUnitOfWork for SqliteOrgUow {
    async fn get_organization(
        &mut self,
        id: OrganizationId,
    ) -> Result<Option<Organization>, StoreError> {
        let uuid = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, name, status, created_at, updated_at FROM organizations WHERE id = ?"#,
            uuid.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Organization::restore(
                OrganizationId::from_uuid(uuid_from(&r.id)?),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                org_status_from(&r.status)?,
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(Some(&r.updated_at))?.ok_or(StoreError::Corrupt)?,
            ))
        })
        .transpose()
    }

    async fn put_organization(&mut self, org: &Organization) -> Result<(), StoreError> {
        let uuid = org.id().as_uuid();
        let id = uuid.as_bytes().as_slice();
        let name = org.name().as_str();
        let status = org.status().as_str();
        let created_at = timestamp_text(Some(org.created_at()))?.ok_or(StoreError::Corrupt)?;
        let updated_at = timestamp_text(Some(org.updated_at()))?.ok_or(StoreError::Corrupt)?;

        let res = sqlx::query!(
            r#"UPDATE organizations SET name = ?, status = ?, updated_at = ? WHERE id = ?"#,
            name,
            status,
            updated_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO organizations (id, name, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?)"#,
                id,
                name,
                status,
                created_at,
                updated_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_membership(
        &mut self,
        org_id: OrganizationId,
        account_id: AccountId,
    ) -> Result<Option<Membership>, StoreError> {
        let org_u = org_id.as_uuid();
        let acct_u = account_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, account_id, role, status, created_at, revoked_at
               FROM memberships WHERE organization_id = ? AND account_id = ?"#,
            org_u.as_bytes().as_slice(),
            acct_u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Membership::restore(
                MembershipId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                AccountId::from_uuid(uuid_from(&r.account_id)?),
                role_from(&r.role)?,
                membership_status_from(&r.status)?,
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(r.revoked_at.as_deref())?,
            ))
        })
        .transpose()
    }

    async fn list_memberships(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Membership>, StoreError> {
        let org_u = org_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, account_id, role, status, created_at, revoked_at
               FROM memberships WHERE organization_id = ?"#,
            org_u.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(Membership::restore(
                    MembershipId::from_uuid(uuid_from(&r.id)?),
                    OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                    AccountId::from_uuid(uuid_from(&r.account_id)?),
                    role_from(&r.role)?,
                    membership_status_from(&r.status)?,
                    timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                    timestamp_parse(r.revoked_at.as_deref())?,
                ))
            })
            .collect()
    }

    async fn list_memberships_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Membership>, StoreError> {
        let plan = MEMBERSHIPS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM memberships WHERE organization_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(org_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let account_ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, organization_id, account_id, role, status, created_at, revoked_at",
            "memberships",
            "account_id",
            " AND organization_id = ?",
            uuid_keys(&account_ids),
            vec![tenant_uuid(org_id.as_uuid())],
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let membership = membership_from_row(row)?;
            hydrated.push((membership.account_id().as_uuid(), membership));
        }
        let items = order_by_key(&account_ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_membership(&mut self, m: &Membership) -> Result<(), StoreError> {
        let id = m.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let org = m.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let acct = m.account_id().as_uuid();
        let acct = acct.as_bytes().as_slice();
        let role = m.role().as_str();
        let status = m.status().as_str();
        let created_at = timestamp_text(Some(m.created_at()))?.ok_or(StoreError::Corrupt)?;
        let revoked_at = timestamp_text(m.revoked_at())?;

        let res = sqlx::query!(
            r#"UPDATE memberships SET role = ?, status = ?, revoked_at = ? WHERE id = ?"#,
            role,
            status,
            revoked_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO memberships (id, organization_id, account_id, role, status, created_at, revoked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)"#,
                id,
                org,
                acct,
                role,
                status,
                created_at,
                revoked_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_group(&mut self, id: GroupId) -> Result<Option<Group>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, created_at FROM groups WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Group::create(
                GroupId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
            ))
        })
        .transpose()
    }

    async fn put_group(&mut self, group: &Group) -> Result<(), StoreError> {
        let id = group.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let org = group.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let name = group.name().as_str();
        let created_at = timestamp_text(Some(group.created_at()))?.ok_or(StoreError::Corrupt)?;

        let res = sqlx::query!(r#"UPDATE groups SET name = ? WHERE id = ?"#, name, id)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO groups (id, organization_id, name, created_at) VALUES (?, ?, ?, ?)"#,
                id,
                org,
                name,
                created_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn add_group_member(&mut self, member: &GroupMember) -> Result<(), StoreError> {
        let gid = member.group_id.as_uuid();
        let aid = member.account_id.as_uuid();
        let added = timestamp_text(Some(member.added_at))?.ok_or(StoreError::Corrupt)?;
        sqlx::query!(
            r#"INSERT OR IGNORE INTO group_members (group_id, account_id, added_at) VALUES (?, ?, ?)"#,
            gid.as_bytes().as_slice(),
            aid.as_bytes().as_slice(),
            added
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn remove_group_member(
        &mut self,
        group_id: GroupId,
        account_id: AccountId,
    ) -> Result<(), StoreError> {
        let gid = group_id.as_uuid();
        let aid = account_id.as_uuid();
        sqlx::query!(
            r#"DELETE FROM group_members WHERE group_id = ? AND account_id = ?"#,
            gid.as_bytes().as_slice(),
            aid.as_bytes().as_slice()
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn list_group_members(
        &mut self,
        group_id: GroupId,
    ) -> Result<Vec<GroupMember>, StoreError> {
        let gid = group_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT group_id, account_id, added_at FROM group_members WHERE group_id = ?"#,
            gid.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(GroupMember {
                    group_id: GroupId::from_uuid(uuid_from(&r.group_id)?),
                    account_id: AccountId::from_uuid(uuid_from(&r.account_id)?),
                    added_at: timestamp_parse(Some(&r.added_at))?.ok_or(StoreError::Corrupt)?,
                })
            })
            .collect()
    }

    async fn find_org_invitation_by_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<OrgInvitation>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, organization_id, email, role, token_digest, created_at, expires_at,
                      accepted_at, accepted_by, revoked_at
               FROM org_invitations WHERE token_digest = ?"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            OrgInvitation::restore(
                OrgInvitationId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                Email::parse(&r.email).map_err(|_| StoreError::Corrupt)?,
                role_from(&r.role)?,
                digest_from(&r.token_digest)?,
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(Some(&r.expires_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(r.accepted_at.as_deref())?,
                r.accepted_by
                    .as_deref()
                    .map(uuid_from)
                    .transpose()?
                    .map(AccountId::from_uuid),
                timestamp_parse(r.revoked_at.as_deref())?,
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn get_org_invitation(
        &mut self,
        id: OrgInvitationId,
    ) -> Result<Option<OrgInvitation>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, email, role, token_digest, created_at, expires_at,
                      accepted_at, accepted_by, revoked_at
               FROM org_invitations WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            OrgInvitation::restore(
                OrgInvitationId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                Email::parse(&r.email).map_err(|_| StoreError::Corrupt)?,
                role_from(&r.role)?,
                digest_from(&r.token_digest)?,
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(Some(&r.expires_at))?.ok_or(StoreError::Corrupt)?,
                timestamp_parse(r.accepted_at.as_deref())?,
                r.accepted_by
                    .as_deref()
                    .map(uuid_from)
                    .transpose()?
                    .map(AccountId::from_uuid),
                timestamp_parse(r.revoked_at.as_deref())?,
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn put_org_invitation(&mut self, inv: &OrgInvitation) -> Result<(), StoreError> {
        let id = inv.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let org = inv.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let email = inv.email().as_str();
        let role = inv.role().as_str();
        let digest = inv.token_digest();
        let digest = digest.as_bytes().as_slice();
        let created_at = timestamp_text(Some(inv.created_at()))?.ok_or(StoreError::Corrupt)?;
        let expires_at = timestamp_text(Some(inv.expires_at()))?.ok_or(StoreError::Corrupt)?;
        let accepted_at = timestamp_text(inv.accepted_at())?;
        let accepted_by = inv.accepted_by().map(|a| a.as_uuid().as_bytes().to_vec());
        let revoked_at = timestamp_text(inv.revoked_at())?;

        let res = sqlx::query!(
            r#"UPDATE org_invitations SET accepted_at = ?, accepted_by = ?, revoked_at = ? WHERE id = ?"#,
            accepted_at,
            accepted_by,
            revoked_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO org_invitations
                   (id, organization_id, email, role, token_digest, created_at, expires_at, accepted_at, accepted_by, revoked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                id,
                org,
                email,
                role,
                digest,
                created_at,
                expires_at,
                accepted_at,
                accepted_by,
                revoked_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn revoke_pending_org_invitations(
        &mut self,
        org_id: OrganizationId,
        email: &str,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let org = org_id.as_uuid();
        let now_txt = timestamp_text(Some(now))?.ok_or(StoreError::Corrupt)?;
        sqlx::query!(
            r#"UPDATE org_invitations SET revoked_at = ?
               WHERE organization_id = ? AND email = ? AND accepted_at IS NULL AND revoked_at IS NULL"#,
            now_txt,
            org.as_bytes().as_slice(),
            email
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn get_policy(
        &mut self,
        org_id: OrganizationId,
        kind: PolicyKind,
    ) -> Result<Option<OrgPolicy>, StoreError> {
        let org = org_id.as_uuid();
        let kind_str = kind.as_str();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, kind, enabled, config_json, updated_at
               FROM org_policies WHERE organization_id = ? AND kind = ?"#,
            org.as_bytes().as_slice(),
            kind_str
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(OrgPolicy::new(
                PolicyId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                policy_kind_from(&r.kind)?,
                r.enabled != 0,
                r.config_json,
                timestamp_parse(Some(&r.updated_at))?.ok_or(StoreError::Corrupt)?,
            ))
        })
        .transpose()
    }

    async fn put_policy(&mut self, policy: &OrgPolicy) -> Result<(), StoreError> {
        let org = policy.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let kind = policy.kind().as_str();
        let id = policy.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let enabled: i64 = i64::from(policy.is_enabled());
        let cfg = policy.config_json();
        let updated = timestamp_text(Some(policy.updated_at()))?.ok_or(StoreError::Corrupt)?;

        let res = sqlx::query!(
            r#"UPDATE org_policies SET enabled = ?, config_json = ?, updated_at = ?
               WHERE organization_id = ? AND kind = ?"#,
            enabled,
            cfg,
            updated,
            org,
            kind
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO org_policies (organization_id, kind, id, enabled, config_json, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)"#,
                org,
                kind,
                id,
                enabled,
                cfg,
                updated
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

    async fn list_audit(
        &mut self,
        org_id: OrganizationId,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let org = org_id.as_uuid();
        let lim = i64::from(limit);
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at
               FROM audit_events WHERE organization_id = ? ORDER BY seq ASC LIMIT ?"#,
            org.as_bytes().as_slice(),
            lim
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(AuditEvent::record(
                    AuditEventId::from_uuid(uuid_from(&r.id)?),
                    r.organization_id
                        .as_deref()
                        .map(uuid_from)
                        .transpose()?
                        .map(OrganizationId::from_uuid),
                    r.actor_account_id
                        .as_deref()
                        .map(uuid_from)
                        .transpose()?
                        .map(AccountId::from_uuid),
                    r.subject_id,
                    r.action,
                    outcome_from(&r.outcome)?,
                    r.metadata,
                    timestamp_parse(Some(&r.occurred_at))?.ok_or(StoreError::Corrupt)?,
                ))
            })
            .collect()
    }

    async fn list_audit_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<AuditEvent>, StoreError> {
        let plan = AUDIT_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM audit_events WHERE organization_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(org_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let seqs = ids
            .iter()
            .map(|raw| raw.parse::<i64>().map_err(|_| StoreError::Corrupt))
            .collect::<Result<Vec<i64>, StoreError>>()?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, organization_id, actor_account_id, subject_id, action, outcome, \
             metadata, occurred_at, seq",
            "audit_events",
            "seq",
            "",
            seqs.iter().map(|seq| SqlValue::Int(*seq)).collect(),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let seq: i64 = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((seq, audit_from_row(row)?));
        }
        let items = order_by_key(&seqs, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        let id = job.id().as_uuid();
        let topic = job.topic();
        let key = job.idempotency_key();
        let payload = job.payload();
        let state = job.state().as_str();
        let attempts = i64::from(job.attempts());
        let max_attempts = i64::from(job.max_attempts());
        let avail = timestamp_text(Some(job.available_at()))?.ok_or(StoreError::Corrupt)?;
        let created = timestamp_text(Some(job.created_at()))?.ok_or(StoreError::Corrupt)?;
        sqlx::query!(
            r#"INSERT INTO outbox_jobs (id, topic, idempotency_key, payload, state, attempts, max_attempts, available_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            id.as_bytes().as_slice(),
            topic,
            key,
            payload,
            state,
            attempts,
            max_attempts,
            avail,
            created
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn lease_next_outbox(
        &mut self,
        owner: &str,
        lease_duration: Seconds,
        now: Timestamp,
    ) -> Result<Option<OutboxJob>, StoreError> {
        let now_txt = timestamp_text(Some(now))?.ok_or(StoreError::Corrupt)?;
        let row = sqlx::query!(
            r#"SELECT id, topic, idempotency_key, payload, state, attempts, max_attempts,
                      lease_owner, lease_until, available_at, created_at
               FROM outbox_jobs
               WHERE (state = 'pending' AND available_at <= ?)
                  OR (state = 'leased' AND lease_until <= ?)
               ORDER BY created_at ASC LIMIT 1"#,
            now_txt,
            now_txt
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let mut job = outbox_from_row(
            &r.id,
            r.topic,
            r.idempotency_key,
            r.payload,
            &r.state,
            r.attempts,
            r.max_attempts,
            r.lease_owner,
            r.lease_until,
            r.available_at,
            r.created_at,
        )?;
        job.acquire_lease(owner, lease_duration, now)
            .map_err(|_| StoreError::Conflict)?;
        self.put_outbox(&job).await?;
        Ok(Some(job))
    }

    async fn put_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        let id = job.id().as_uuid();
        let state = job.state().as_str();
        let attempts = i64::from(job.attempts());
        let owner = job.lease_owner();
        let until = timestamp_text(job.lease_until())?;
        let avail = timestamp_text(Some(job.available_at()))?.ok_or(StoreError::Corrupt)?;
        sqlx::query!(
            r#"UPDATE outbox_jobs SET state = ?, attempts = ?, lease_owner = ?, lease_until = ?, available_at = ?
               WHERE id = ?"#,
            state,
            attempts,
            owner,
            until,
            avail,
            id.as_bytes().as_slice()
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn list_dead_letter_outbox(&mut self) -> Result<Vec<OutboxJob>, StoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, topic, idempotency_key, payload, state, attempts, max_attempts,
                      lease_owner, lease_until, available_at, created_at
               FROM outbox_jobs WHERE state = 'dead_letter'"#
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                outbox_from_row(
                    &r.id,
                    r.topic,
                    r.idempotency_key,
                    r.payload,
                    &r.state,
                    r.attempts,
                    r.max_attempts,
                    r.lease_owner,
                    r.lease_until,
                    r.available_at,
                    r.created_at,
                )
            })
            .collect()
    }

    async fn get_outbox(&mut self, id: OutboxJobId) -> Result<Option<OutboxJob>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, topic, idempotency_key, payload, state, attempts, max_attempts,
                      lease_owner, lease_until, available_at, created_at
               FROM outbox_jobs WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            outbox_from_row(
                &r.id,
                r.topic,
                r.idempotency_key,
                r.payload,
                &r.state,
                r.attempts,
                r.max_attempts,
                r.lease_owner,
                r.lease_until,
                r.available_at,
                r.created_at,
            )
        })
        .transpose()
    }

    async fn list_organizations_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<Organization>, StoreError> {
        let acct = account_id.as_uuid();
        let rows = sqlx::query(
            "SELECT organization_id FROM memberships WHERE account_id = ? AND status = 'active'",
        )
        .bind(acct.as_bytes().as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let id = OrganizationId::from_uuid(uuid_from(&id)?);
            if let Some(org) = self.get_organization(id).await? {
                out.push(org);
            }
        }
        Ok(out)
    }

    async fn list_organizations_for_account_page(
        &mut self,
        account_id: AccountId,
        query: &ListQuery,
    ) -> Result<Page<Organization>, StoreError> {
        let plan = ORGANIZATIONS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM memberships m JOIN organizations o ON o.id = m.organization_id \
             WHERE m.account_id = ? AND m.status = 'active'{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(account_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, name, status, created_at, updated_at",
            "organizations",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let org = organization_from_row(row)?;
            hydrated.push((org.id().as_uuid(), org));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_org_invitations(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<OrgInvitation>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query("SELECT id FROM org_invitations WHERE organization_id = ?")
            .bind(org.as_bytes().as_slice())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(inv) = self
                .get_org_invitation(OrgInvitationId::from_uuid(uuid_from(&id)?))
                .await?
            {
                out.push(inv);
            }
        }
        Ok(out)
    }

    async fn list_org_invitations_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<OrgInvitation>, StoreError> {
        let plan = INVITATIONS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM org_invitations WHERE organization_id = ?{}{}",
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
            "id, organization_id, email, role, token_digest, created_at, expires_at, \
             accepted_at, accepted_by, revoked_at",
            "org_invitations",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let invitation = org_invitation_from_row(row)?;
            hydrated.push((invitation.id().as_uuid(), invitation));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_groups(&mut self, org_id: OrganizationId) -> Result<Vec<Group>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query("SELECT id FROM groups WHERE organization_id = ?")
            .bind(org.as_bytes().as_slice())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(group) = self.get_group(GroupId::from_uuid(uuid_from(&id)?)).await? {
                out.push(group);
            }
        }
        Ok(out)
    }

    async fn list_groups_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Group>, StoreError> {
        let plan = GROUPS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM groups WHERE organization_id = ?{}{}",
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
            "groups",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let group = group_from_row(row)?;
            hydrated.push((group.id().as_uuid(), group));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_policies(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<OrgPolicy>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query("SELECT kind FROM org_policies WHERE organization_id = ?")
            .bind(org.as_bytes().as_slice())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let kind: String = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let kind = policy_kind_from(&kind)?;
            if let Some(policy) = self.get_policy(org_id, kind).await? {
                out.push(policy);
            }
        }
        Ok(out)
    }

    async fn list_policies_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<OrgPolicy>, StoreError> {
        let plan = POLICIES_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM org_policies WHERE organization_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(org_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, organization_id, kind, enabled, config_json, updated_at",
            "org_policies",
            "kind",
            " AND organization_id = ?",
            ids.iter().map(|raw| SqlValue::Text(raw.clone())).collect(),
            vec![tenant_uuid(org_id.as_uuid())],
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let policy = policy_from_row(row)?;
            hydrated.push((policy.kind().as_str().to_owned(), policy));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn organization_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Organization, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let status: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let updated: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    Ok(Organization::restore(
        OrganizationId::from_uuid(uuid_from(&id)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        org_status_from(&status)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&updated))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn membership_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Membership, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let account: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let role: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let status: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<String> = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    Ok(Membership::restore(
        MembershipId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        AccountId::from_uuid(uuid_from(&account)?),
        role_from(&role)?,
        membership_status_from(&status)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(revoked.as_deref())?,
    ))
}

fn group_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Group, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    Ok(Group::create(
        GroupId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn org_invitation_from_row(row: sqlx::sqlite::SqliteRow) -> Result<OrgInvitation, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let email: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let role: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let digest: Vec<u8> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let created: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let expires: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let accepted_at: Option<String> = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let accepted_by: Option<Vec<u8>> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<String> = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
    OrgInvitation::restore(
        OrgInvitationId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        Email::parse(&email).map_err(|_| StoreError::Corrupt)?,
        role_from(&role)?,
        digest_from(&digest)?,
        timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&expires))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(accepted_at.as_deref())?,
        accepted_by
            .as_deref()
            .map(uuid_from)
            .transpose()?
            .map(AccountId::from_uuid),
        timestamp_parse(revoked.as_deref())?,
    )
    .map_err(|_| StoreError::Corrupt)
}

fn policy_from_row(row: sqlx::sqlite::SqliteRow) -> Result<OrgPolicy, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let kind: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let enabled: i64 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let config_json: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let updated: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    Ok(OrgPolicy::new(
        PolicyId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        policy_kind_from(&kind)?,
        enabled != 0,
        config_json,
        timestamp_parse(Some(&updated))?.ok_or(StoreError::Corrupt)?,
    ))
}

#[allow(clippy::too_many_arguments)]
fn outbox_from_row(
    id: &[u8],
    topic: String,
    idempotency_key: String,
    payload: String,
    state: &str,
    attempts: i64,
    max_attempts: i64,
    lease_owner: Option<String>,
    lease_until: Option<String>,
    available_at: String,
    created_at: String,
) -> Result<OutboxJob, StoreError> {
    Ok(OutboxJob::restore(
        OutboxJobId::from_uuid(uuid_from(id)?),
        topic,
        idempotency_key,
        payload,
        outbox_state_from(state)?,
        u32::try_from(attempts).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(max_attempts).map_err(|_| StoreError::Corrupt)?,
        lease_owner,
        timestamp_parse(lease_until.as_deref())?,
        timestamp_parse(Some(&available_at))?.ok_or(StoreError::Corrupt)?,
        timestamp_parse(Some(&created_at))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn org_status_from(code: &str) -> Result<OrganizationStatus, StoreError> {
    match code {
        "active" => Ok(OrganizationStatus::Active),
        "suspended" => Ok(OrganizationStatus::Suspended),
        "deleted" => Ok(OrganizationStatus::Deleted),
        _ => Err(StoreError::Corrupt),
    }
}

fn role_from(code: &str) -> Result<OrganizationRole, StoreError> {
    match code {
        "owner" => Ok(OrganizationRole::Owner),
        "admin" => Ok(OrganizationRole::Admin),
        "manager" | "viewer" => Ok(OrganizationRole::Viewer),
        "member" => Ok(OrganizationRole::Member),
        _ => Err(StoreError::Corrupt),
    }
}

fn membership_status_from(code: &str) -> Result<MembershipStatus, StoreError> {
    match code {
        "active" => Ok(MembershipStatus::Active),
        "suspended" => Ok(MembershipStatus::Suspended),
        "revoked" => Ok(MembershipStatus::Revoked),
        _ => Err(StoreError::Corrupt),
    }
}

fn policy_kind_from(code: &str) -> Result<PolicyKind, StoreError> {
    match code {
        "require_two_factor" => Ok(PolicyKind::RequireTwoFactor),
        "session_lifetime" => Ok(PolicyKind::SessionLifetime),
        "disable_personal_export" => Ok(PolicyKind::DisablePersonalExport),
        _ => Err(StoreError::Corrupt),
    }
}

fn outcome_from(code: &str) -> Result<AuditOutcome, StoreError> {
    match code {
        "success" => Ok(AuditOutcome::Success),
        "denied" => Ok(AuditOutcome::Denied),
        "failed" => Ok(AuditOutcome::Failed),
        _ => Err(StoreError::Corrupt),
    }
}

fn audit_from_row(row: sqlx::sqlite::SqliteRow) -> Result<AuditEvent, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let organization: Option<Vec<u8>> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let actor: Option<Vec<u8>> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let subject: Option<String> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let action: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let outcome: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let metadata: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let occurred: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    Ok(AuditEvent::record(
        AuditEventId::from_uuid(uuid_from(&id)?),
        organization
            .as_deref()
            .map(uuid_from)
            .transpose()?
            .map(OrganizationId::from_uuid),
        actor
            .as_deref()
            .map(uuid_from)
            .transpose()?
            .map(AccountId::from_uuid),
        subject,
        action,
        outcome_from(&outcome)?,
        metadata,
        timestamp_parse(Some(&occurred))?.ok_or(StoreError::Corrupt)?,
    ))
}

fn outbox_state_from(code: &str) -> Result<OutboxJobState, StoreError> {
    match code {
        "pending" => Ok(OutboxJobState::Pending),
        "leased" => Ok(OutboxJobState::Leased),
        "completed" => Ok(OutboxJobState::Completed),
        "dead_letter" => Ok(OutboxJobState::DeadLetter),
        _ => Err(StoreError::Corrupt),
    }
}
