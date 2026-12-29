//! Behavioral contract for Organization, Access, Audit, and Outbox persistence.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::ports::OrganizationUnitOfWorkFactory;
use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Email, Group, GroupId,
    GroupMember, Membership, MembershipId, OrgInvitation, OrgInvitationId, OrgPolicy, Organization,
    OrganizationId, OrganizationRole, OutboxJob, OutboxJobId, OutboxJobState, PolicyId, PolicyKind,
    Seconds, SecretDigest, Timestamp,
};
use uuid::Uuid;

use super::identity::ContractError;

/// A persistence backend under the Organization/Audit/Outbox contract.
#[async_trait]
pub trait OrgBackend: OrganizationUnitOfWorkFactory {
    /// Removes all organization/audit/outbox state so the next case starts clean.
    async fn reset_org(&self) -> Result<(), StoreError>;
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

const T0: Timestamp = Timestamp::from_secs(2_000);

/// Runs every Organization/Audit/Outbox contract case against `backend`.
pub async fn run_org_contract<B: OrgBackend + ?Sized>(backend: &B) -> Result<(), ContractError> {
    org_membership_group_policy_round_trip(backend).await?;
    org_invitation_uniqueness(backend).await?;
    audit_append_and_outbox_lease_idempotency(backend).await?;
    Ok(())
}

async fn org_membership_group_policy_round_trip<B: OrgBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_org().await?;
    let org_id = OrganizationId::from_uuid(u(101));
    let acct_id = AccountId::from_uuid(u(102));
    let org = Organization::create(
        org_id,
        DisplayName::parse("Acme").map_err(|_| ContractError::Assertion("name"))?,
        T0,
    );
    let mem = Membership::enroll(
        MembershipId::from_uuid(u(103)),
        org_id,
        acct_id,
        OrganizationRole::Owner,
        T0,
    );
    let group = Group::create(
        GroupId::from_uuid(u(104)),
        org_id,
        DisplayName::parse("Ops").map_err(|_| ContractError::Assertion("gname"))?,
        T0,
    );
    let gm = GroupMember {
        group_id: group.id(),
        account_id: acct_id,
        added_at: T0,
    };
    let policy = OrgPolicy::new(
        PolicyId::from_uuid(u(105)),
        org_id,
        PolicyKind::RequireTwoFactor,
        true,
        "{}".to_owned(),
        T0,
    );

    let mut uow = backend.begin().await?;
    uow.put_organization(&org).await?;
    uow.put_membership(&mem).await?;
    uow.put_group(&group).await?;
    uow.add_group_member(&gm).await?;
    uow.put_policy(&policy).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_organization(org_id).await? == Some(org),
        "org mismatch",
    )?;
    ensure(
        uow.get_membership(org_id, acct_id).await? == Some(mem),
        "membership mismatch",
    )?;
    ensure(
        uow.list_group_members(group.id()).await?.len() == 1,
        "group member missing",
    )?;
    ensure(
        uow.get_policy(org_id, PolicyKind::RequireTwoFactor)
            .await?
            .is_some_and(|p| p.is_enabled()),
        "policy mismatch",
    )?;
    Ok(())
}

async fn org_invitation_uniqueness<B: OrgBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_org().await?;
    let org_id = OrganizationId::from_uuid(u(201));
    let org = Organization::create(
        org_id,
        DisplayName::parse("Beta").map_err(|_| ContractError::Assertion("name"))?,
        T0,
    );
    let inv1 = OrgInvitation::issue(
        OrgInvitationId::from_uuid(u(202)),
        org_id,
        Email::parse("a@example.com")?,
        OrganizationRole::Member,
        SecretDigest::from_bytes([0x66; 32]),
        T0,
        Timestamp::from_secs(3_000),
    )?;
    let inv2 = OrgInvitation::issue(
        OrgInvitationId::from_uuid(u(203)),
        org_id,
        Email::parse("b@example.com")?,
        OrganizationRole::Member,
        SecretDigest::from_bytes([0x66; 32]),
        T0,
        Timestamp::from_secs(3_000),
    )?;

    let mut uow = backend.begin().await?;
    uow.put_organization(&org).await?;
    uow.put_org_invitation(&inv1).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.put_org_invitation(&inv2).await == Err(StoreError::Conflict),
        "duplicate org invitation digest must conflict",
    )?;
    Ok(())
}

async fn audit_append_and_outbox_lease_idempotency<B: OrgBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_org().await?;
    let org_id = OrganizationId::from_uuid(u(301));
    let audit = AuditEvent::record(
        AuditEventId::from_uuid(u(302)),
        Some(org_id),
        None,
        None,
        "org.test",
        AuditOutcome::Success,
        "ok",
        T0,
    );
    let job = OutboxJob::enqueue(
        OutboxJobId::from_uuid(u(303)),
        "org.offboard",
        "idem-1",
        "{}",
        2,
        T0,
    )?;
    let dup_job = OutboxJob::enqueue(
        OutboxJobId::from_uuid(u(304)),
        "org.offboard",
        "idem-1",
        "{}",
        2,
        T0,
    )?;

    let mut uow = backend.begin().await?;
    uow.append_audit(&audit).await?;
    uow.enqueue_outbox(&job).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.enqueue_outbox(&dup_job).await == Err(StoreError::Conflict),
        "duplicate idempotency key must conflict",
    )?;
    drop(uow);

    let mut uow = backend.begin().await?;
    let events = uow.list_audit(org_id, 10).await?;
    ensure(events.len() == 1 && events[0] == audit, "audit mismatch")?;

    let mut leased = uow
        .lease_next_outbox("w1", Seconds::from_secs(30), T0)
        .await?
        .ok_or(ContractError::Assertion("expected leased job"))?;
    leased.complete()?;
    uow.put_outbox(&leased).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_outbox(job.id())
            .await?
            .is_some_and(|j| j.state() == OutboxJobState::Completed),
        "outbox job not completed",
    )?;
    Ok(())
}
