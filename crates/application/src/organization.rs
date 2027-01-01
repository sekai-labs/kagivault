//! Organization, Access, Audit, and Outbox use cases.

use kagivault_domain::{
    AccountId, AuditEvent, AuditEventId, AuditOutcome, DisplayName, Email, Group, GroupId,
    GroupMember, Membership, MembershipId, MembershipStatus, OrgAction, OrgInvitation,
    OrgInvitationId, OrgPolicy, Organization, OrganizationId, OrganizationRole, OutboxJob,
    OutboxJobId, PolicyId, PolicyKind, Seconds, SessionState, check_rekey_eligibility,
    is_org_action_allowed,
};

use crate::error::ApplicationError;
use crate::ports::{
    Clock, CollectionRekeyHook, Entropy, IdGenerator, IdentityUnitOfWorkFactory,
    OrganizationUnitOfWork, OrganizationUnitOfWorkFactory, TokenHasher,
};

pub(crate) async fn authorize_org(
    uow: &mut dyn OrganizationUnitOfWork,
    principal: AccountId,
    org_id: OrganizationId,
    action: OrgAction,
) -> Result<Membership, ApplicationError> {
    let _org = uow
        .get_organization(org_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let membership = uow
        .get_membership(org_id, principal)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if membership.status() != MembershipStatus::Active {
        return Err(ApplicationError::NotFound);
    }
    if !is_org_action_allowed(membership.role(), action) {
        return Err(ApplicationError::Forbidden);
    }
    Ok(membership)
}

/// Opens a short-lived Organization transaction and checks that `principal`
/// is an active member permitted to perform `action`.
pub async fn require_org_action(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    action: OrgAction,
) -> Result<Membership, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, action).await
}

/// Lists organizations where `principal` has an active membership.
pub async fn list_organizations(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
) -> Result<Vec<Organization>, ApplicationError> {
    let mut uow = factory.begin().await?;
    Ok(uow.list_organizations_for_account(principal).await?)
}

/// Lists one page of organizations where `principal` has an active membership.
pub async fn list_organizations_page(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Organization>, ApplicationError> {
    let mut uow = factory.begin().await?;
    Ok(uow
        .list_organizations_for_account_page(principal, query)
        .await?)
}

/// Creates an organization with `principal` as its initial `Owner`.
pub async fn create_organization(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    name: DisplayName,
) -> Result<OrganizationId, ApplicationError> {
    let now = clock.now();
    let org_id = OrganizationId::from_uuid(ids.next_uuid());
    let org = Organization::create(org_id, name, now);
    let membership = Membership::enroll(
        MembershipId::from_uuid(ids.next_uuid()),
        org_id,
        principal,
        OrganizationRole::Owner,
        now,
    );
    let audit = AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(org_id.as_uuid().to_string()),
        "organization.create",
        AuditOutcome::Success,
        "",
        now,
    );

    let mut uow = factory.begin().await?;
    uow.put_organization(&org).await?;
    uow.put_membership(&membership).await?;
    uow.append_audit(&audit).await?;
    uow.commit().await?;
    Ok(org_id)
}

/// Invites a user by email to join `org_id` with `role`.
#[allow(clippy::too_many_arguments)]
pub async fn invite_org_member(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    principal: AccountId,
    org_id: OrganizationId,
    email: Email,
    role: OrganizationRole,
    ttl: Seconds,
) -> Result<(OrgInvitationId, [u8; 32]), ApplicationError> {
    let now = clock.now();
    let expires_at = now
        .checked_add(ttl)
        .ok_or(kagivault_domain::DomainError::TimestampOverflow)?;
    let mut raw_token = [0u8; 32];
    entropy
        .fill(&mut raw_token)
        .map_err(|_| ApplicationError::Crypto)?;
    let digest = hasher.sha256(&raw_token);

    let mut uow = factory.begin().await?;
    let actor = authorize_org(&mut *uow, principal, org_id, OrgAction::ManageMembers).await?;
    // Only an Owner may grant Owner; Admin may grant up to Admin.
    if matches!(role, OrganizationRole::Owner) && actor.role() != OrganizationRole::Owner {
        return Err(ApplicationError::Forbidden);
    }
    let inv_id = OrgInvitationId::from_uuid(ids.next_uuid());
    let inv = OrgInvitation::issue(inv_id, org_id, email, role, digest, now, expires_at)?;
    uow.put_org_invitation(&inv).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(inv_id.as_uuid().to_string()),
        "organization.member_invited",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok((inv_id, raw_token))
}

/// Accepts an organization invitation for `principal`.
pub async fn accept_org_invitation(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    principal: AccountId,
    principal_email: &Email,
    raw_token: &[u8],
) -> Result<MembershipId, ApplicationError> {
    let now = clock.now();
    let digest = hasher.sha256(raw_token);
    let mut uow = factory.begin().await?;
    let mut inv = uow
        .find_org_invitation_by_digest(digest)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if inv.email() != principal_email {
        return Err(ApplicationError::Forbidden);
    }
    inv.accept(principal, now)?;
    let membership_id = MembershipId::from_uuid(ids.next_uuid());
    let membership = Membership::enroll(
        membership_id,
        inv.organization_id(),
        principal,
        inv.role(),
        now,
    );
    uow.put_org_invitation(&inv).await?;
    uow.put_membership(&membership).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(inv.organization_id()),
        Some(principal),
        Some(membership_id.as_uuid().to_string()),
        "organization.member_joined",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(membership_id)
}

/// Creates a group within `org_id`.
pub async fn create_group(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    name: DisplayName,
) -> Result<GroupId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ManageGroups).await?;
    let group_id = GroupId::from_uuid(ids.next_uuid());
    let group = Group::create(group_id, org_id, name, now);
    uow.put_group(&group).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(group_id.as_uuid().to_string()),
        "organization.group_created",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(group_id)
}

/// Adds an active org member to `group_id`.
pub async fn add_group_member(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    org_id: OrganizationId,
    group_id: GroupId,
    target_account_id: AccountId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ManageGroups).await?;
    let group = uow
        .get_group(group_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if group.organization_id() != org_id {
        return Err(ApplicationError::NotFound);
    }
    let target = uow
        .get_membership(org_id, target_account_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if target.status() != MembershipStatus::Active {
        return Err(ApplicationError::Forbidden);
    }
    uow.add_group_member(&GroupMember {
        group_id,
        account_id: target_account_id,
        added_at: now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Sets an organization policy.
#[allow(clippy::too_many_arguments)]
pub async fn set_org_policy(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    kind: PolicyKind,
    enabled: bool,
    config_json: String,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ManagePolicies).await?;
    let policy = OrgPolicy::new(
        PolicyId::from_uuid(ids.next_uuid()),
        org_id,
        kind,
        enabled,
        config_json,
        now,
    );
    uow.put_policy(&policy).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(kind.as_str().to_owned()),
        "organization.policy_updated",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Offboards `target_account_id` from `org_id`:
/// - Revokes membership and pending invitations;
/// - Revokes active Identity sessions;
/// - Blocks if no remaining active member holds a collection key grant;
/// - Never deletes personal vaults;
/// - Records AuditEvent + OutboxJob in the same transaction.
#[allow(clippy::too_many_arguments)]
pub async fn offboard_member(
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    identity_factory: &dyn IdentityUnitOfWorkFactory,
    rekey_hook: &dyn CollectionRekeyHook,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    target_account_id: AccountId,
    target_email: &str,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut org_uow = org_factory.begin().await?;
    let actor = authorize_org(&mut *org_uow, principal, org_id, OrgAction::ManageMembers).await?;

    let target = org_uow
        .get_membership(org_id, target_account_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;

    // Only an Owner may remove another Owner or an Admin.
    if target.role().is_admin() && actor.role() != OrganizationRole::Owner {
        return Err(ApplicationError::Forbidden);
    }

    // Never remove the last active Owner.
    if target.role() == OrganizationRole::Owner {
        let active_owners = org_uow
            .list_memberships(org_id)
            .await?
            .into_iter()
            .filter(|m| {
                m.status() == MembershipStatus::Active && m.role() == OrganizationRole::Owner
            })
            .count();
        if active_owners <= 1 {
            return Err(ApplicationError::Forbidden);
        }
    }

    let remaining = rekey_hook
        .remaining_grant_holders(org_id, target_account_id)
        .await?;
    check_rekey_eligibility(remaining)?;
    drop(org_uow);

    // Revoke permissions/grants and active sessions before committing the
    // membership change so failures never leave an offboarded member active.
    rekey_hook
        .revoke_member_access(org_id, target_account_id, now)
        .await?;
    let mut id_uow = identity_factory.begin().await?;
    for mut sess in id_uow.list_sessions_by_account(target_account_id).await? {
        if sess.state() != SessionState::Revoked {
            sess.revoke();
            id_uow.put_session(&sess).await?;
        }
    }
    id_uow.commit().await?;

    let mut org_uow = org_factory.begin().await?;
    authorize_org(&mut *org_uow, principal, org_id, OrgAction::ManageMembers).await?;
    let mut target = org_uow
        .get_membership(org_id, target_account_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    target.revoke(now);
    org_uow.put_membership(&target).await?;
    org_uow
        .revoke_pending_org_invitations(org_id, target_email, now)
        .await?;

    org_uow
        .append_audit(&AuditEvent::record(
            AuditEventId::from_uuid(ids.next_uuid()),
            Some(org_id),
            Some(principal),
            Some(target_account_id.as_uuid().to_string()),
            "organization.member_offboarded",
            AuditOutcome::Success,
            "",
            now,
        ))
        .await?;

    let job = OutboxJob::enqueue(
        OutboxJobId::from_uuid(ids.next_uuid()),
        "organization.member_offboarded",
        format!(
            "offboard:{}:{}",
            org_id.as_uuid(),
            target_account_id.as_uuid()
        ),
        format!(
            "{{\"orgId\":\"{}\",\"accountId\":\"{}\"}}",
            org_id.as_uuid(),
            target_account_id.as_uuid()
        ),
        3,
        now,
    )?;
    org_uow.enqueue_outbox(&job).await?;
    org_uow.commit().await?;
    Ok(())
}

/// Lists organization members for an authorized principal.
pub async fn list_org_members(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<Membership>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_memberships(org_id).await?)
}

/// Lists one page of organization members.
pub async fn list_org_members_page(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Membership>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_memberships_page(org_id, query).await?)
}

/// Lists one page of organization invitations.
pub async fn list_org_invitations_page(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<OrgInvitation>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ManageMembers).await?;
    Ok(uow.list_org_invitations_page(org_id, query).await?)
}

/// Lists one page of organization groups.
pub async fn list_org_groups_page(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Group>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_groups_page(org_id, query).await?)
}

/// Lists one page of organization policies.
pub async fn list_org_policies_page(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<OrgPolicy>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_policies_page(org_id, query).await?)
}

/// Lists one page of audit events for an authorized principal.
pub async fn list_org_audit_page(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<AuditEvent>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewAudit).await?;
    Ok(uow.list_audit_page(org_id, query).await?)
}

/// Lists organization invitations for an authorized principal.
pub async fn list_org_invitations(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<OrgInvitation>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ManageMembers).await?;
    Ok(uow.list_org_invitations(org_id).await?)
}

/// Lists organization groups for an authorized principal.
pub async fn list_org_groups(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<Group>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_groups(org_id).await?)
}

/// Lists organization policies for an authorized principal.
pub async fn list_org_policies(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<OrgPolicy>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewOrganization).await?;
    Ok(uow.list_policies(org_id).await?)
}

/// Lists organization audit events for an authorized principal.
pub async fn list_org_audit(
    factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    limit: u32,
) -> Result<Vec<AuditEvent>, ApplicationError> {
    let mut uow = factory.begin().await?;
    authorize_org(&mut *uow, principal, org_id, OrgAction::ViewAudit).await?;
    let events = uow.list_audit(org_id, limit).await?;
    Ok(events)
}

/// Processes one leased outbox job using `handler`.
pub async fn process_next_outbox_job<F, Fut>(
    factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    worker_id: &str,
    lease_duration: Seconds,
    retry_backoff: Seconds,
    handler: F,
) -> Result<bool, ApplicationError>
where
    F: FnOnce(OutboxJob) -> Fut,
    Fut: std::future::Future<Output = Result<(), ()>>,
{
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let Some(mut job) = uow
        .lease_next_outbox(worker_id, lease_duration, now)
        .await?
    else {
        return Ok(false);
    };
    uow.commit().await?;

    let outcome = handler(job.clone()).await;
    let mut uow = factory.begin().await?;
    match outcome {
        Ok(()) => job.complete()?,
        Err(()) => job.fail(retry_backoff, clock.now())?,
    }
    uow.put_outbox(&job).await?;
    uow.commit().await?;
    Ok(true)
}
