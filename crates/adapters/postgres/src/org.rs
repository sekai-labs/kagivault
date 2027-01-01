//! PostgreSQL adapter for `OrganizationUnitOfWorkFactory` and `OrganizationUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{ListQuery, Page, PageSpec, SearchCol, ValueKind};
use kagivault_application::ports::{OrganizationUnitOfWork, OrganizationUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Email, Group, GroupId,
    GroupMember, Membership, MembershipId, MembershipStatus, OrgInvitation, OrgInvitationId,
    OrgPolicy, Organization, OrganizationId, OrganizationRole, OrganizationStatus, OutboxJob,
    OutboxJobId, OutboxJobState, PolicyId, PolicyKind, Seconds, SecretDigest, Timestamp,
};
use sqlx::{Postgres, Row as _, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::paging::{TenantBind, in_page_order, page_ids, page_uuid, rows_for_keys};
use crate::{
    PgStore, digest_from, map_error, opt_timestamp_value, timestamp_from, timestamp_value,
};

impl PgStore {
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
impl OrganizationUnitOfWorkFactory for PgStore {
    async fn begin(&self) -> Result<Box<dyn OrganizationUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(PgOrgUow { tx }))
    }
}

struct PgOrgUow {
    tx: Transaction<'static, Postgres>,
}

#[async_trait]
impl OrganizationUnitOfWork for PgOrgUow {
    async fn get_organization(
        &mut self,
        id: OrganizationId,
    ) -> Result<Option<Organization>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, name, status, created_at, updated_at FROM organizations WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Organization::restore(
                OrganizationId::from_uuid(r.id),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                org_status_from(&r.status)?,
                timestamp_from(r.created_at),
                timestamp_from(r.updated_at),
            ))
        })
        .transpose()
    }

    async fn put_organization(&mut self, org: &Organization) -> Result<(), StoreError> {
        let id = org.id().as_uuid();
        let name = org.name().as_str();
        let status = org.status().as_str();
        let created_at = timestamp_value(org.created_at())?;
        let updated_at = timestamp_value(org.updated_at())?;

        let res = sqlx::query!(
            r#"UPDATE organizations SET name = $1, status = $2, updated_at = $3 WHERE id = $4"#,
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
                   VALUES ($1, $2, $3, $4, $5)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, account_id, role, status, created_at, revoked_at
               FROM memberships WHERE organization_id = $1 AND account_id = $2"#,
            org_id.as_uuid(),
            account_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Membership::restore(
                MembershipId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                AccountId::from_uuid(r.account_id),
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
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, account_id, role, status, created_at, revoked_at
               FROM memberships WHERE organization_id = $1"#,
            org_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(Membership::restore(
                    MembershipId::from_uuid(r.id),
                    OrganizationId::from_uuid(r.organization_id),
                    AccountId::from_uuid(r.account_id),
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
            search: &[],
            sorts: &[
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
                ("role", "LOWER(role)", "LOWER(role)", ValueKind::Text),
                ("status", "LOWER(status)", "LOWER(status)", ValueKind::Text),
            ],
            default_sort: "created_at",
            default_desc: false,
            id: ("account_id", "account_id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "memberships",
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
            "memberships",
            "id, organization_id, account_id, role, status, created_at, revoked_at",
            "account_id",
            Some(("organization_id = $2", TenantBind::Uuid(org_id.as_uuid()))),
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let account: Uuid = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let role: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let status: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let revoked: Option<OffsetDateTime> =
                row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                account,
                Membership::restore(
                    MembershipId::from_uuid(id),
                    OrganizationId::from_uuid(org),
                    AccountId::from_uuid(account),
                    role_from(&role)?,
                    membership_status_from(&status)?,
                    timestamp_from(created),
                    revoked.map(timestamp_from),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_membership(&mut self, m: &Membership) -> Result<(), StoreError> {
        let id = m.id().as_uuid();
        let org = m.organization_id().as_uuid();
        let acct = m.account_id().as_uuid();
        let role = m.role().as_str();
        let status = m.status().as_str();
        let created_at = timestamp_value(m.created_at())?;
        let revoked_at = opt_timestamp_value(m.revoked_at())?;

        let res = sqlx::query!(
            r#"UPDATE memberships SET role = $1, status = $2, revoked_at = $3 WHERE id = $4"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, created_at FROM groups WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Group::create(
                GroupId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                DisplayName::parse(&r.name).map_err(|_| StoreError::Corrupt)?,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_group(&mut self, group: &Group) -> Result<(), StoreError> {
        let id = group.id().as_uuid();
        let org = group.organization_id().as_uuid();
        let name = group.name().as_str();
        let created_at = timestamp_value(group.created_at())?;

        let res = sqlx::query!(r#"UPDATE groups SET name = $1 WHERE id = $2"#, name, id)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO groups (id, organization_id, name, created_at) VALUES ($1, $2, $3, $4)"#,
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
        let added = timestamp_value(member.added_at)?;
        sqlx::query!(
            r#"INSERT INTO group_members (group_id, account_id, added_at)
               VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
            member.group_id.as_uuid(),
            member.account_id.as_uuid(),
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
        sqlx::query!(
            r#"DELETE FROM group_members WHERE group_id = $1 AND account_id = $2"#,
            group_id.as_uuid(),
            account_id.as_uuid()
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
        let rows = sqlx::query!(
            r#"SELECT group_id, account_id, added_at FROM group_members WHERE group_id = $1"#,
            group_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(GroupMember {
                    group_id: GroupId::from_uuid(r.group_id),
                    account_id: AccountId::from_uuid(r.account_id),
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
                      accepted_at, accepted_by, revoked_at
               FROM org_invitations WHERE token_digest = $1"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            OrgInvitation::restore(
                OrgInvitationId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                Email::parse(&r.email).map_err(|_| StoreError::Corrupt)?,
                role_from(&r.role)?,
                digest_from(&r.token_digest)?,
                timestamp_from(r.created_at),
                timestamp_from(r.expires_at),
                r.accepted_at.map(timestamp_from),
                r.accepted_by.map(AccountId::from_uuid),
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, email, role, token_digest, created_at, expires_at,
                      accepted_at, accepted_by, revoked_at
               FROM org_invitations WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            OrgInvitation::restore(
                OrgInvitationId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                Email::parse(&r.email).map_err(|_| StoreError::Corrupt)?,
                role_from(&r.role)?,
                digest_from(&r.token_digest)?,
                timestamp_from(r.created_at),
                timestamp_from(r.expires_at),
                r.accepted_at.map(timestamp_from),
                r.accepted_by.map(AccountId::from_uuid),
                r.revoked_at.map(timestamp_from),
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn put_org_invitation(&mut self, inv: &OrgInvitation) -> Result<(), StoreError> {
        let id = inv.id().as_uuid();
        let org = inv.organization_id().as_uuid();
        let email = inv.email().as_str();
        let role = inv.role().as_str();
        let digest = inv.token_digest();
        let digest = digest.as_bytes().as_slice();
        let created_at = timestamp_value(inv.created_at())?;
        let expires_at = timestamp_value(inv.expires_at())?;
        let accepted_at = opt_timestamp_value(inv.accepted_at())?;
        let accepted_by = inv.accepted_by().map(AccountId::as_uuid);
        let revoked_at = opt_timestamp_value(inv.revoked_at())?;

        let res = sqlx::query!(
            r#"UPDATE org_invitations SET accepted_at = $1, accepted_by = $2, revoked_at = $3 WHERE id = $4"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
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
        let now_ts = timestamp_value(now)?;
        sqlx::query!(
            r#"UPDATE org_invitations SET revoked_at = $1
               WHERE organization_id = $2 AND email = $3 AND accepted_at IS NULL AND revoked_at IS NULL"#,
            now_ts,
            org_id.as_uuid(),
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, kind, enabled, config_json, updated_at
               FROM org_policies WHERE organization_id = $1 AND kind = $2"#,
            org_id.as_uuid(),
            kind.as_str()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(OrgPolicy::new(
                PolicyId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                policy_kind_from(&r.kind)?,
                r.enabled,
                r.config_json,
                timestamp_from(r.updated_at),
            ))
        })
        .transpose()
    }

    async fn put_policy(&mut self, policy: &OrgPolicy) -> Result<(), StoreError> {
        let org = policy.organization_id().as_uuid();
        let kind = policy.kind().as_str();
        let id = policy.id().as_uuid();
        let enabled = policy.is_enabled();
        let cfg = policy.config_json();
        let updated = timestamp_value(policy.updated_at())?;

        let res = sqlx::query!(
            r#"UPDATE org_policies SET enabled = $1, config_json = $2, updated_at = $3
               WHERE organization_id = $4 AND kind = $5"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6)"#,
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
        let org = event.organization_id().map(OrganizationId::as_uuid);
        let actor = event.actor_account_id().map(AccountId::as_uuid);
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

    async fn list_audit(
        &mut self,
        org_id: OrganizationId,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let lim = i64::from(limit);
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at
               FROM audit_events WHERE organization_id = $1 ORDER BY seq ASC LIMIT $2"#,
            org_id.as_uuid(),
            lim
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(AuditEvent::record(
                    AuditEventId::from_uuid(r.id),
                    r.organization_id.map(OrganizationId::from_uuid),
                    r.actor_account_id.map(AccountId::from_uuid),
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
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
            id,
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
               WHERE (state = 'pending' AND available_at <= $1)
                  OR (state = 'leased' AND lease_until <= $1)
               ORDER BY created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED"#,
            now_ts
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let mut job = outbox_from_row(
            r.id,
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
            r#"UPDATE outbox_jobs SET state = $1, attempts = $2, lease_owner = $3, lease_until = $4, available_at = $5
               WHERE id = $6"#,
            state,
            attempts,
            owner,
            until,
            avail,
            id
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
                    r.id,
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
        let row = sqlx::query!(
            r#"SELECT id, topic, idempotency_key, payload, state, attempts, max_attempts,
                      lease_owner, lease_until, available_at, created_at
               FROM outbox_jobs WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            outbox_from_row(
                r.id,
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
        let rows = sqlx::query(
            "SELECT organization_id FROM memberships WHERE account_id = $1 AND status = 'active'",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(org) = self.get_organization(OrganizationId::from_uuid(id)).await? {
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
        let spec = PageSpec {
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
                    "(EXTRACT(EPOCH FROM o.created_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "name",
            default_desc: false,
            id: ("o.id", "o.id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "memberships m JOIN organizations o ON o.id = m.organization_id",
            "m.account_id = $1 AND m.status = 'active'",
            &[TenantBind::Uuid(account_id.as_uuid())],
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
            "organizations",
            "id, name, status, created_at, updated_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let name: String = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let status: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let updated: OffsetDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                Organization::restore(
                    OrganizationId::from_uuid(id),
                    DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
                    org_status_from(&status)?,
                    timestamp_from(created),
                    timestamp_from(updated),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_org_invitations(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<OrgInvitation>, StoreError> {
        let rows = sqlx::query("SELECT id FROM org_invitations WHERE organization_id = $1")
            .bind(org_id.as_uuid())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(inv) = self
                .get_org_invitation(OrgInvitationId::from_uuid(id))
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
        let spec = PageSpec {
            search: &[],
            sorts: &[
                ("email", "LOWER(email)", "LOWER(email)", ValueKind::Text),
                ("role", "LOWER(role)", "LOWER(role)", ValueKind::Text),
                (
                    "expires_at",
                    "expires_at",
                    "(EXTRACT(EPOCH FROM expires_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "email",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "org_invitations",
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
            "org_invitations",
            "id, organization_id, email, role, token_digest, created_at, expires_at, accepted_at, \
             accepted_by, revoked_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let email: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let role: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let digest: Vec<u8> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let expires: OffsetDateTime = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let accepted_at: Option<OffsetDateTime> =
                row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let accepted_by: Option<Uuid> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            let revoked: Option<OffsetDateTime> =
                row.try_get(9).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                OrgInvitation::restore(
                    OrgInvitationId::from_uuid(id),
                    OrganizationId::from_uuid(org),
                    Email::parse(&email).map_err(|_| StoreError::Corrupt)?,
                    role_from(&role)?,
                    digest_from(&digest)?,
                    timestamp_from(created),
                    timestamp_from(expires),
                    accepted_at.map(timestamp_from),
                    accepted_by.map(AccountId::from_uuid),
                    revoked.map(timestamp_from),
                )
                .map_err(|_| StoreError::Corrupt)?,
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_groups(&mut self, org_id: OrganizationId) -> Result<Vec<Group>, StoreError> {
        let rows = sqlx::query("SELECT id FROM groups WHERE organization_id = $1")
            .bind(org_id.as_uuid())
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_error)?;
        let mut out = Vec::new();
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            if let Some(group) = self.get_group(GroupId::from_uuid(id)).await? {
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
        let spec = PageSpec {
            search: &[],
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
            "groups",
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
            "groups",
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
                Group::create(
                    GroupId::from_uuid(id),
                    OrganizationId::from_uuid(org),
                    DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
                    timestamp_from(created),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_policies(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<OrgPolicy>, StoreError> {
        let rows = sqlx::query("SELECT kind FROM org_policies WHERE organization_id = $1")
            .bind(org_id.as_uuid())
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
        let spec = PageSpec {
            search: &[],
            sorts: &[
                ("kind", "LOWER(kind)", "LOWER(kind)", ValueKind::Text),
                (
                    "updated_at",
                    "updated_at",
                    "(EXTRACT(EPOCH FROM updated_at))::bigint",
                    ValueKind::Timestamp,
                ),
            ],
            default_sort: "kind",
            default_desc: false,
            id: ("LOWER(kind)", "LOWER(kind)", ValueKind::Text),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "org_policies",
            "organization_id = $1",
            &[TenantBind::Uuid(org_id.as_uuid())],
            spec,
            query,
        )
        .await?;
        let rows = rows_for_keys(
            &mut self.tx,
            "org_policies",
            "id, organization_id, kind, enabled, config_json, updated_at",
            "kind",
            Some(("organization_id = $2", TenantBind::Uuid(org_id.as_uuid()))),
            &ids,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let kind: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let enabled: bool = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let config: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let updated: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                kind.clone(),
                OrgPolicy::new(
                    PolicyId::from_uuid(id),
                    OrganizationId::from_uuid(org),
                    policy_kind_from(&kind)?,
                    enabled,
                    config,
                    timestamp_from(updated),
                ),
            ));
        }
        let items = in_page_order(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_audit_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<AuditEvent>, StoreError> {
        let spec = PageSpec {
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
                    expr: "REPLACE(actor_account_id::text, '-', '')",
                    hex_uuid: true,
                },
            ],
            sorts: &[
                (
                    "occurred_at",
                    "occurred_at",
                    "(EXTRACT(EPOCH FROM occurred_at))::bigint",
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
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "audit_events",
            "organization_id = $1",
            &[TenantBind::Uuid(org_id.as_uuid())],
            spec,
            query,
        )
        .await?;
        let keys = ids
            .iter()
            .map(|id| id.parse::<i64>().map_err(|_| StoreError::Corrupt))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows_for_keys(
            &mut self.tx,
            "audit_events",
            "seq, id, organization_id, actor_account_id, subject_id, action, outcome, metadata, \
             occurred_at",
            "seq",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let seq: i64 = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let id: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let org: Option<Uuid> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let actor: Option<Uuid> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let subject: Option<String> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let action: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let outcome: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let metadata: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let occurred: OffsetDateTime = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                seq,
                AuditEvent::record(
                    AuditEventId::from_uuid(id),
                    org.map(OrganizationId::from_uuid),
                    actor.map(AccountId::from_uuid),
                    subject,
                    action,
                    outcome_from(&outcome)?,
                    metadata,
                    timestamp_from(occurred),
                ),
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

#[allow(clippy::too_many_arguments)]
fn outbox_from_row(
    id: Uuid,
    topic: String,
    idempotency_key: String,
    payload: String,
    state: &str,
    attempts: i32,
    max_attempts: i32,
    lease_owner: Option<String>,
    lease_until: Option<OffsetDateTime>,
    available_at: OffsetDateTime,
    created_at: OffsetDateTime,
) -> Result<OutboxJob, StoreError> {
    Ok(OutboxJob::restore(
        OutboxJobId::from_uuid(id),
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
