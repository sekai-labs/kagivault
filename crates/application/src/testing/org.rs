//! In-memory Organization, Access, Audit, and Outbox store for unit tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kagivault_domain::{
    AccountId, AuditEvent, Group, GroupId, GroupMember, Membership, OrgInvitation, OrgInvitationId,
    OrgPolicy, Organization, OrganizationId, OutboxJob, OutboxJobId, OutboxJobState, PolicyKind,
    Seconds, SecretDigest, Timestamp,
};

use crate::StoreError;
use crate::ports::{OrganizationUnitOfWork, OrganizationUnitOfWorkFactory};

#[derive(Clone, Debug, Default)]
struct OrgState {
    orgs: BTreeMap<OrganizationId, Organization>,
    memberships: BTreeMap<(OrganizationId, AccountId), Membership>,
    groups: BTreeMap<GroupId, Group>,
    group_members: BTreeMap<(GroupId, AccountId), GroupMember>,
    invitations: BTreeMap<OrgInvitationId, OrgInvitation>,
    policies: BTreeMap<(OrganizationId, String), OrgPolicy>,
    audit: Vec<AuditEvent>,
    outbox: BTreeMap<OutboxJobId, OutboxJob>,
}

/// In-memory factory implementing `OrganizationUnitOfWorkFactory`.
#[derive(Clone, Debug, Default)]
pub struct MemoryOrgStore {
    state: Arc<Mutex<OrgState>>,
}

impl MemoryOrgStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = OrgState::default();
    }
}

#[async_trait]
impl OrganizationUnitOfWorkFactory for MemoryOrgStore {
    async fn begin(&self) -> Result<Box<dyn OrganizationUnitOfWork>, StoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Ok(Box::new(MemoryOrgUow {
            store: Arc::clone(&self.state),
            state,
        }))
    }
}

struct MemoryOrgUow {
    store: Arc<Mutex<OrgState>>,
    state: OrgState,
}

#[async_trait]
impl OrganizationUnitOfWork for MemoryOrgUow {
    async fn get_organization(
        &mut self,
        id: OrganizationId,
    ) -> Result<Option<Organization>, StoreError> {
        Ok(self.state.orgs.get(&id).cloned())
    }

    async fn put_organization(&mut self, org: &Organization) -> Result<(), StoreError> {
        self.state.orgs.insert(org.id(), org.clone());
        Ok(())
    }

    async fn get_membership(
        &mut self,
        org_id: OrganizationId,
        account_id: AccountId,
    ) -> Result<Option<Membership>, StoreError> {
        Ok(self.state.memberships.get(&(org_id, account_id)).cloned())
    }

    async fn list_memberships(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Membership>, StoreError> {
        Ok(self
            .state
            .memberships
            .values()
            .filter(|m| m.organization_id() == org_id)
            .cloned()
            .collect())
    }

    async fn put_membership(&mut self, membership: &Membership) -> Result<(), StoreError> {
        self.state.memberships.insert(
            (membership.organization_id(), membership.account_id()),
            membership.clone(),
        );
        Ok(())
    }

    async fn list_organizations_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<Organization>, StoreError> {
        let org_ids: Vec<OrganizationId> = self
            .state
            .memberships
            .values()
            .filter(|m| {
                m.account_id() == account_id
                    && m.status() == kagivault_domain::MembershipStatus::Active
            })
            .map(|m| m.organization_id())
            .collect();
        Ok(org_ids
            .into_iter()
            .filter_map(|id| self.state.orgs.get(&id).cloned())
            .collect())
    }

    async fn list_org_invitations(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<OrgInvitation>, StoreError> {
        Ok(self
            .state
            .invitations
            .values()
            .filter(|i| i.organization_id() == org_id)
            .cloned()
            .collect())
    }

    async fn list_groups(&mut self, org_id: OrganizationId) -> Result<Vec<Group>, StoreError> {
        Ok(self
            .state
            .groups
            .values()
            .filter(|g| g.organization_id() == org_id)
            .cloned()
            .collect())
    }

    async fn list_policies(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<OrgPolicy>, StoreError> {
        Ok(self
            .state
            .policies
            .values()
            .filter(|p| p.organization_id() == org_id)
            .cloned()
            .collect())
    }

    async fn get_group(&mut self, id: GroupId) -> Result<Option<Group>, StoreError> {
        Ok(self.state.groups.get(&id).cloned())
    }

    async fn put_group(&mut self, group: &Group) -> Result<(), StoreError> {
        self.state.groups.insert(group.id(), group.clone());
        Ok(())
    }

    async fn add_group_member(&mut self, member: &GroupMember) -> Result<(), StoreError> {
        self.state
            .group_members
            .insert((member.group_id, member.account_id), *member);
        Ok(())
    }

    async fn remove_group_member(
        &mut self,
        group_id: GroupId,
        account_id: AccountId,
    ) -> Result<(), StoreError> {
        self.state.group_members.remove(&(group_id, account_id));
        Ok(())
    }

    async fn list_group_members(
        &mut self,
        group_id: GroupId,
    ) -> Result<Vec<GroupMember>, StoreError> {
        Ok(self
            .state
            .group_members
            .values()
            .filter(|m| m.group_id == group_id)
            .copied()
            .collect())
    }

    async fn find_org_invitation_by_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<OrgInvitation>, StoreError> {
        Ok(self
            .state
            .invitations
            .values()
            .find(|i| i.token_digest() == digest)
            .cloned())
    }

    async fn get_org_invitation(
        &mut self,
        id: OrgInvitationId,
    ) -> Result<Option<OrgInvitation>, StoreError> {
        Ok(self.state.invitations.get(&id).cloned())
    }

    async fn put_org_invitation(&mut self, inv: &OrgInvitation) -> Result<(), StoreError> {
        if self
            .state
            .invitations
            .values()
            .any(|e| e.id() != inv.id() && e.token_digest() == inv.token_digest())
        {
            return Err(StoreError::Conflict);
        }
        self.state.invitations.insert(inv.id(), inv.clone());
        Ok(())
    }

    async fn revoke_pending_org_invitations(
        &mut self,
        org_id: OrganizationId,
        email: &str,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        for inv in self.state.invitations.values_mut() {
            if inv.organization_id() == org_id
                && inv.email().as_str() == email
                && inv.accepted_at().is_none()
            {
                let _ = inv.revoke(now);
            }
        }
        Ok(())
    }

    async fn get_policy(
        &mut self,
        org_id: OrganizationId,
        kind: PolicyKind,
    ) -> Result<Option<OrgPolicy>, StoreError> {
        Ok(self
            .state
            .policies
            .get(&(org_id, kind.as_str().to_owned()))
            .cloned())
    }

    async fn put_policy(&mut self, policy: &OrgPolicy) -> Result<(), StoreError> {
        self.state.policies.insert(
            (policy.organization_id(), policy.kind().as_str().to_owned()),
            policy.clone(),
        );
        Ok(())
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        self.state.audit.push(event.clone());
        Ok(())
    }

    async fn list_audit(
        &mut self,
        org_id: OrganizationId,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self
            .state
            .audit
            .iter()
            .filter(|e| e.organization_id() == Some(org_id))
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        if self
            .state
            .outbox
            .values()
            .any(|e| e.id() != job.id() && e.idempotency_key() == job.idempotency_key())
        {
            return Err(StoreError::Conflict);
        }
        self.state.outbox.insert(job.id(), job.clone());
        Ok(())
    }

    async fn lease_next_outbox(
        &mut self,
        owner: &str,
        lease_duration: Seconds,
        now: Timestamp,
    ) -> Result<Option<OutboxJob>, StoreError> {
        for job in self.state.outbox.values_mut() {
            if job.acquire_lease(owner, lease_duration, now).is_ok() {
                return Ok(Some(job.clone()));
            }
        }
        Ok(None)
    }

    async fn put_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        self.state.outbox.insert(job.id(), job.clone());
        Ok(())
    }

    async fn list_dead_letter_outbox(&mut self) -> Result<Vec<OutboxJob>, StoreError> {
        Ok(self
            .state
            .outbox
            .values()
            .filter(|j| j.state() == OutboxJobState::DeadLetter)
            .cloned()
            .collect())
    }

    async fn get_outbox(&mut self, id: OutboxJobId) -> Result<Option<OutboxJob>, StoreError> {
        Ok(self.state.outbox.get(&id).cloned())
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let Self { store, state } = *self;
        *store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
        Ok(())
    }
}
