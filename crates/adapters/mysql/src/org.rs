//! MySQL adapter for `OrganizationUnitOfWorkFactory` and `OrganizationUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{
    ListQuery, Page, PageSpec, SearchCol, SqlValue, ValueKind,
};
use kagivault_application::ports::{OrganizationUnitOfWork, OrganizationUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Email, Group, GroupId,
    GroupMember, Membership, MembershipId, MembershipStatus, OrgInvitation, OrgInvitationId,
    OrgPolicy, Organization, OrganizationId, OrganizationRole, OrganizationStatus, OutboxJob,
    OutboxJobId, OutboxJobState, PolicyId, PolicyKind, Seconds, SecretDigest, Timestamp,
};
use sqlx::{MySql, Row as _, Transaction};
use time::PrimitiveDateTime;

use crate::{
    MySqlStore, digest_from, map_error, opt_timestamp_value, paging::KeyKind, paging::NO_SEARCH,
    paging::fetch_in, paging::fetch_page, paging::hydrate_page, timestamp_from, timestamp_value,
    uuid_from,
};

const MEMBERSHIP_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    ("role", "role", "LOWER(role)", ValueKind::Text),
    ("status", "status", "LOWER(status)", ValueKind::Text),
];

const ORGANIZATION_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("name", "o.name", "LOWER(o.name)", ValueKind::Text),
    ("status", "o.status", "LOWER(o.status)", ValueKind::Text),
    (
        "created_at",
        "o.created_at",
        "CAST(UNIX_TIMESTAMP(o.created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const INVITATION_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("email", "email", "LOWER(email)", ValueKind::Text),
    ("role", "role", "LOWER(role)", ValueKind::Text),
    (
        "expires_at",
        "expires_at",
        "CAST(UNIX_TIMESTAMP(expires_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const GROUP_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("name", "name", "LOWER(name)", ValueKind::Text),
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const POLICY_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    ("kind", "kind", "LOWER(kind)", ValueKind::Text),
    (
        "updated_at",
        "updated_at",
        "CAST(UNIX_TIMESTAMP(updated_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
];

const AUDIT_SEARCH: &[SearchCol] = &[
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
        expr: "LOWER(HEX(actor_account_id))",
        hex_uuid: true,
    },
];

const AUDIT_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "occurred_at",
        "occurred_at",
        "CAST(UNIX_TIMESTAMP(occurred_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    ("action", "action", "LOWER(action)", ValueKind::Text),
    ("outcome", "outcome", "LOWER(outcome)", ValueKind::Text),
];

impl MySqlStore {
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
        sqlx::query!("DELETE FROM `groups`")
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
impl OrganizationUnitOfWorkFactory for MySqlStore {
    async fn begin(&self) -> Result<Box<dyn OrganizationUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(MySqlOrgUow { tx }))
    }
}

struct MySqlOrgUow {
    tx: Transaction<'static, MySql>,
}

#[async_trait]
impl OrganizationUnitOfWork for MySqlOrgUow {
    async fn get_organization(
        &mut self,
        id: OrganizationId,
    ) -> Result<Option<Organization>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, name, status, created_at, updated_at FROM organizations WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Organization::restore(
                OrganizationId::from_uuid(uuid_from(&r.id)?),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                org_status_from(&r.status)?,
                timestamp_from(r.created_at),
                timestamp_from(r.updated_at),
            ))
        })
        .transpose()
    }

    async fn put_organization(&mut self, org: &Organization) -> Result<(), StoreError> {
        let u = org.id().as_uuid();
        let id = u.as_bytes().as_slice();
        let name = org.name().as_str();
        let status = org.status().as_str();
        let created_at = timestamp_value(org.created_at())?;
        let updated_at = timestamp_value(org.updated_at())?;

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
        let org = org_id.as_uuid();
        let acct = account_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, account_id, role, status, created_at, revoked_at
               FROM memberships WHERE organization_id = ? AND account_id = ?"#,
            org.as_bytes().as_slice(),
            acct.as_bytes().as_slice()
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
                timestamp_from(r.created_at),
                r.revoked_at.map(timestamp_from),
            ))
        })
        .transpose()
    }

    async fn list_memberships(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Membership>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, account_id, role, status, created_at, revoked_at
               FROM memberships WHERE organization_id = ?"#,
            org.as_bytes().as_slice()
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
                    timestamp_from(r.created_at),
                    r.revoked_at.map(timestamp_from),
                ))
            })
            .collect()
    }

    async fn list_memberships_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Membership>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: MEMBERSHIP_SORTS,
            default_sort: "created_at",
            default_desc: false,
            id: ("account_id", "LOWER(HEX(account_id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM memberships WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, account_id, role, status, created_at, revoked_at, \
             LOWER(HEX(account_id)) AS page_key FROM memberships \
             WHERE organization_id = ? AND account_id IN",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| membership_from_row(&row))?;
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
        let created_at = timestamp_value(m.created_at())?;
        let revoked_at = opt_timestamp_value(m.revoked_at())?;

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
            r#"SELECT id, organization_id, name, created_at FROM `groups` WHERE id = ?"#,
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
                timestamp_from(r.created_at),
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
        let created_at = timestamp_value(group.created_at())?;

        let res = sqlx::query!(r#"UPDATE `groups` SET name = ? WHERE id = ?"#, name, id)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO `groups` (id, organization_id, name, created_at) VALUES (?, ?, ?, ?)"#,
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
        let added = timestamp_value(member.added_at)?;
        sqlx::query!(
            r#"INSERT IGNORE INTO group_members (group_id, account_id, added_at) VALUES (?, ?, ?)"#,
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
                    added_at: timestamp_from(r.added_at),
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
                      accepted_at, accepted_by AS "accepted_by: Vec<u8>", revoked_at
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
                timestamp_from(r.created_at),
                timestamp_from(r.expires_at),
                r.accepted_at.map(timestamp_from),
                r.accepted_by
                    .as_deref()
                    .map(uuid_from)
                    .transpose()?
                    .map(AccountId::from_uuid),
                r.revoked_at.map(timestamp_from),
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
                      accepted_at, accepted_by AS "accepted_by: Vec<u8>", revoked_at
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
                timestamp_from(r.created_at),
                timestamp_from(r.expires_at),
                r.accepted_at.map(timestamp_from),
                r.accepted_by
                    .as_deref()
                    .map(uuid_from)
                    .transpose()?
                    .map(AccountId::from_uuid),
                r.revoked_at.map(timestamp_from),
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
        let created_at = timestamp_value(inv.created_at())?;
        let expires_at = timestamp_value(inv.expires_at())?;
        let accepted_at = opt_timestamp_value(inv.accepted_at())?;
        let accepted_by = inv.accepted_by().map(|a| a.as_uuid().as_bytes().to_vec());
        let revoked_at = opt_timestamp_value(inv.revoked_at())?;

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
        let now_ts = timestamp_value(now)?;
        sqlx::query!(
            r#"UPDATE org_invitations SET revoked_at = ?
               WHERE organization_id = ? AND email = ? AND accepted_at IS NULL AND revoked_at IS NULL"#,
            now_ts,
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, kind, enabled, config_json, updated_at
               FROM org_policies WHERE organization_id = ? AND kind = ?"#,
            org.as_bytes().as_slice(),
            kind.as_str()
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
                timestamp_from(r.updated_at),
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
        let enabled: i8 = i8::from(policy.is_enabled());
        let cfg = policy.config_json();
        let updated = timestamp_value(policy.updated_at())?;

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

    async fn list_audit(
        &mut self,
        org_id: OrganizationId,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let org = org_id.as_uuid();
        let lim = i64::from(limit);
        let rows = sqlx::query!(
            r#"SELECT id, organization_id AS "organization_id: Vec<u8>", actor_account_id AS "actor_account_id: Vec<u8>",
                      subject_id, action, outcome, metadata, occurred_at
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
                    timestamp_from(r.occurred_at),
                ))
            })
            .collect()
    }

    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        let id = job.id().as_uuid();
        let topic = job.topic();
        let key = job.idempotency_key();
        let payload = job.payload();
        let state = job.state().as_str();
        let attempts = i32::try_from(job.attempts()).map_err(|_| StoreError::Corrupt)?;
        let max_attempts = i32::try_from(job.max_attempts()).map_err(|_| StoreError::Corrupt)?;
        let avail = timestamp_value(job.available_at())?;
        let created = timestamp_value(job.created_at())?;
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
        let now_ts = timestamp_value(now)?;
        let row = sqlx::query!(
            r#"SELECT id, topic, idempotency_key, payload, state, attempts, max_attempts,
                      lease_owner, lease_until, available_at, created_at
               FROM outbox_jobs
               WHERE (state = 'pending' AND available_at <= ?)
                  OR (state = 'leased' AND lease_until <= ?)
               ORDER BY created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED"#,
            now_ts,
            now_ts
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
        let attempts = i32::try_from(job.attempts()).map_err(|_| StoreError::Corrupt)?;
        let owner = job.lease_owner();
        let until = opt_timestamp_value(job.lease_until())?;
        let avail = timestamp_value(job.available_at())?;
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
            if let Some(org) = self
                .get_organization(OrganizationId::from_uuid(uuid_from(&id)?))
                .await?
            {
                out.push(org);
            }
        }
        Ok(out)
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

    async fn list_groups(&mut self, org_id: OrganizationId) -> Result<Vec<Group>, StoreError> {
        let org = org_id.as_uuid();
        let rows = sqlx::query("SELECT id FROM `groups` WHERE organization_id = ?")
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

    async fn list_organizations_for_account_page(
        &mut self,
        account_id: AccountId,
        query: &ListQuery,
    ) -> Result<Page<Organization>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: ORGANIZATION_SORTS,
            default_sort: "name",
            default_desc: false,
            id: ("o.id", "LOWER(HEX(o.id))", ValueKind::Uuid),
        };
        let account = account_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM memberships m JOIN organizations o ON o.id = m.organization_id \
             WHERE m.account_id = ? AND m.status = 'active'",
            &[SqlValue::Uuid(account.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, name, status, created_at, updated_at, LOWER(HEX(id)) AS page_key \
             FROM organizations WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| organization_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_org_invitations_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<OrgInvitation>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: INVITATION_SORTS,
            default_sort: "email",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM org_invitations WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, email, role, token_digest, created_at, expires_at, \
             accepted_at, accepted_by, revoked_at, LOWER(HEX(id)) AS page_key \
             FROM org_invitations WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| invitation_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_groups_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Group>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: GROUP_SORTS,
            default_sort: "name",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM `groups` WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, name, created_at, LOWER(HEX(id)) AS page_key \
             FROM `groups` WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| group_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_policies_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<OrgPolicy>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: POLICY_SORTS,
            default_sort: "kind",
            default_desc: false,
            id: ("kind", "LOWER(kind)", ValueKind::Text),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM org_policies WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Text,
            "SELECT id, organization_id, kind, enabled, config_json, updated_at, \
             LOWER(kind) AS page_key FROM org_policies \
             WHERE organization_id = ? AND LOWER(kind) IN",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| policy_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_audit_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<AuditEvent>, StoreError> {
        let spec = PageSpec {
            search: AUDIT_SEARCH,
            sorts: AUDIT_SORTS,
            default_sort: "occurred_at",
            default_desc: true,
            id: ("seq", "seq", ValueKind::Int),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM audit_events WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Int,
            "SELECT id, organization_id, actor_account_id, subject_id, action, outcome, metadata, \
             occurred_at, CAST(seq AS CHAR) AS page_key FROM audit_events WHERE seq IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, audit_from_row)?;
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn audit_from_row(row: sqlx::mysql::MySqlRow) -> Result<AuditEvent, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Option<Vec<u8>> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let actor: Option<Vec<u8>> = row
        .try_get("actor_account_id")
        .map_err(|_| StoreError::Corrupt)?;
    let subject: Option<String> = row.try_get("subject_id").map_err(|_| StoreError::Corrupt)?;
    let action: String = row.try_get("action").map_err(|_| StoreError::Corrupt)?;
    let outcome: String = row.try_get("outcome").map_err(|_| StoreError::Corrupt)?;
    let metadata: String = row.try_get("metadata").map_err(|_| StoreError::Corrupt)?;
    let occurred: PrimitiveDateTime = row
        .try_get("occurred_at")
        .map_err(|_| StoreError::Corrupt)?;
    Ok(AuditEvent::record(
        AuditEventId::from_uuid(uuid_from(&id)?),
        org.as_deref()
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
        timestamp_from(occurred),
    ))
}

fn organization_from_row(row: &sqlx::mysql::MySqlRow) -> Result<Organization, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get("name").map_err(|_| StoreError::Corrupt)?;
    let status: String = row.try_get("status").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    let updated: PrimitiveDateTime = row.try_get("updated_at").map_err(|_| StoreError::Corrupt)?;
    Ok(Organization::restore(
        OrganizationId::from_uuid(uuid_from(&id)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        org_status_from(&status)?,
        timestamp_from(created),
        timestamp_from(updated),
    ))
}

fn membership_from_row(row: &sqlx::mysql::MySqlRow) -> Result<Membership, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let account: Vec<u8> = row.try_get("account_id").map_err(|_| StoreError::Corrupt)?;
    let role: String = row.try_get("role").map_err(|_| StoreError::Corrupt)?;
    let status: String = row.try_get("status").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<PrimitiveDateTime> =
        row.try_get("revoked_at").map_err(|_| StoreError::Corrupt)?;
    Ok(Membership::restore(
        MembershipId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        AccountId::from_uuid(uuid_from(&account)?),
        role_from(&role)?,
        membership_status_from(&status)?,
        timestamp_from(created),
        revoked.map(timestamp_from),
    ))
}

fn invitation_from_row(row: &sqlx::mysql::MySqlRow) -> Result<OrgInvitation, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let email: String = row.try_get("email").map_err(|_| StoreError::Corrupt)?;
    let role: String = row.try_get("role").map_err(|_| StoreError::Corrupt)?;
    let token: Vec<u8> = row
        .try_get("token_digest")
        .map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    let expires: PrimitiveDateTime = row.try_get("expires_at").map_err(|_| StoreError::Corrupt)?;
    let accepted: Option<PrimitiveDateTime> = row
        .try_get("accepted_at")
        .map_err(|_| StoreError::Corrupt)?;
    let accepted_by: Option<Vec<u8>> = row
        .try_get("accepted_by")
        .map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<PrimitiveDateTime> =
        row.try_get("revoked_at").map_err(|_| StoreError::Corrupt)?;
    OrgInvitation::restore(
        OrgInvitationId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        Email::parse(&email).map_err(|_| StoreError::Corrupt)?,
        role_from(&role)?,
        digest_from(&token)?,
        timestamp_from(created),
        timestamp_from(expires),
        accepted.map(timestamp_from),
        accepted_by
            .as_deref()
            .map(uuid_from)
            .transpose()?
            .map(AccountId::from_uuid),
        revoked.map(timestamp_from),
    )
    .map_err(|_| StoreError::Corrupt)
}

fn group_from_row(row: &sqlx::mysql::MySqlRow) -> Result<Group, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get("name").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    Ok(Group::create(
        GroupId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        timestamp_from(created),
    ))
}

fn policy_from_row(row: &sqlx::mysql::MySqlRow) -> Result<OrgPolicy, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let kind: String = row.try_get("kind").map_err(|_| StoreError::Corrupt)?;
    let enabled: i8 = row.try_get("enabled").map_err(|_| StoreError::Corrupt)?;
    let config: String = row
        .try_get("config_json")
        .map_err(|_| StoreError::Corrupt)?;
    let updated: PrimitiveDateTime = row.try_get("updated_at").map_err(|_| StoreError::Corrupt)?;
    Ok(OrgPolicy::new(
        PolicyId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        policy_kind_from(&kind)?,
        enabled != 0,
        config,
        timestamp_from(updated),
    ))
}

#[allow(clippy::too_many_arguments)]
fn outbox_from_row(
    id: &[u8],
    topic: String,
    idempotency_key: String,
    payload: String,
    state: &str,
    attempts: i32,
    max_attempts: i32,
    lease_owner: Option<String>,
    lease_until: Option<PrimitiveDateTime>,
    available_at: PrimitiveDateTime,
    created_at: PrimitiveDateTime,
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
        lease_until.map(timestamp_from),
        timestamp_from(available_at),
        timestamp_from(created_at),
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

fn outbox_state_from(code: &str) -> Result<OutboxJobState, StoreError> {
    match code {
        "pending" => Ok(OutboxJobState::Pending),
        "leased" => Ok(OutboxJobState::Leased),
        "completed" => Ok(OutboxJobState::Completed),
        "dead_letter" => Ok(OutboxJobState::DeadLetter),
        _ => Err(StoreError::Corrupt),
    }
}
