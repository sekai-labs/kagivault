//! In-memory Identity unit-of-work store for deterministic unit tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use kagivault_domain::{
    Account, AccountId, AccountPublicKeys, CredentialRecord, Device, DeviceId, DomainEvent,
    EmergencyAccessGrant, EmergencyAccessId, Invitation, InvitationId, MachineIdentity,
    MachineIdentityId, OrganizationId, RecoveryEnrollment, SecretDigest, Session, SessionId,
    TwoFactorEnrollment, TwoFactorMethod,
};

use crate::StoreError;
use crate::ports::{IdentityUnitOfWork, IdentityUnitOfWorkFactory};

#[derive(Clone, Debug, Default)]
struct State {
    accounts: BTreeMap<AccountId, Account>,
    sessions: BTreeMap<SessionId, Session>,
    devices: BTreeMap<DeviceId, Device>,
    credentials: BTreeMap<AccountId, CredentialRecord>,
    recoveries: BTreeMap<AccountId, RecoveryEnrollment>,
    two_factors: BTreeMap<(AccountId, u8), TwoFactorEnrollment>,
    invitations: BTreeMap<InvitationId, Invitation>,
    emergency_access: BTreeMap<EmergencyAccessId, EmergencyAccessGrant>,
    machine_identities: BTreeMap<MachineIdentityId, MachineIdentity>,
    account_keys: BTreeMap<AccountId, AccountPublicKeys>,
    events: Vec<DomainEvent>,
}

fn method_key(method: TwoFactorMethod) -> u8 {
    match method {
        TwoFactorMethod::Totp => 1,
        TwoFactorMethod::Email => 2,
        TwoFactorMethod::WebAuthn => 3,
        TwoFactorMethod::RecoveryCode => 4,
    }
}

/// In-memory factory implementing the Identity unit-of-work ports.
#[derive(Clone, Debug, Default)]
pub struct MemoryIdentityStore {
    state: Arc<Mutex<State>>,
}

impl MemoryIdentityStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Discards all committed state.
    pub fn reset(&self) {
        *self.lock() = State::default();
    }

    /// Returns all committed domain events.
    #[must_use]
    pub fn events(&self) -> Vec<DomainEvent> {
        self.lock().events.clone()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl IdentityUnitOfWorkFactory for MemoryIdentityStore {
    async fn begin(&self) -> Result<Box<dyn IdentityUnitOfWork>, StoreError> {
        let state = self.lock().clone();
        Ok(Box::new(MemoryUnitOfWork {
            store: Arc::clone(&self.state),
            state,
        }))
    }
}

struct MemoryUnitOfWork {
    store: Arc<Mutex<State>>,
    state: State,
}

#[async_trait]
impl IdentityUnitOfWork for MemoryUnitOfWork {
    async fn get_account(&mut self, id: AccountId) -> Result<Option<Account>, StoreError> {
        Ok(self.state.accounts.get(&id).cloned())
    }

    async fn find_account_by_email(&mut self, email: &str) -> Result<Option<Account>, StoreError> {
        Ok(self
            .state
            .accounts
            .values()
            .find(|account| account.email().as_str() == email)
            .cloned())
    }

    async fn put_account(&mut self, account: &Account) -> Result<(), StoreError> {
        if self
            .state
            .accounts
            .values()
            .any(|existing| existing.id() != account.id() && existing.email() == account.email())
        {
            return Err(StoreError::Conflict);
        }
        self.state.accounts.insert(account.id(), account.clone());
        Ok(())
    }

    async fn get_session(&mut self, id: SessionId) -> Result<Option<Session>, StoreError> {
        Ok(self.state.sessions.get(&id).cloned())
    }

    async fn find_session_by_token_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<Session>, StoreError> {
        Ok(self
            .state
            .sessions
            .values()
            .find(|session| session.token_digest() == Some(digest))
            .cloned())
    }

    async fn list_sessions_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<Session>, StoreError> {
        Ok(self
            .state
            .sessions
            .values()
            .filter(|session| session.account_id() == account_id)
            .cloned()
            .collect())
    }

    async fn put_session(&mut self, session: &Session) -> Result<(), StoreError> {
        self.state.sessions.insert(session.id(), session.clone());
        Ok(())
    }

    async fn get_device(&mut self, id: DeviceId) -> Result<Option<Device>, StoreError> {
        Ok(self.state.devices.get(&id).cloned())
    }

    async fn put_device(&mut self, device: &Device) -> Result<(), StoreError> {
        self.state.devices.insert(device.id(), device.clone());
        Ok(())
    }

    async fn delete_device(&mut self, id: DeviceId) -> Result<(), StoreError> {
        self.state.devices.remove(&id);
        Ok(())
    }

    async fn get_credential_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        Ok(self.state.credentials.get(&account_id).cloned())
    }

    async fn put_credential(&mut self, credential: &CredentialRecord) -> Result<(), StoreError> {
        self.state
            .credentials
            .insert(credential.account_id(), credential.clone());
        Ok(())
    }

    async fn get_recovery_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<RecoveryEnrollment>, StoreError> {
        Ok(self.state.recoveries.get(&account_id).cloned())
    }

    async fn put_recovery(&mut self, recovery: &RecoveryEnrollment) -> Result<(), StoreError> {
        self.state
            .recoveries
            .insert(recovery.account_id(), recovery.clone());
        Ok(())
    }

    async fn list_two_factors(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<TwoFactorEnrollment>, StoreError> {
        Ok(self
            .state
            .two_factors
            .iter()
            .filter(|((acct, _), _)| *acct == account_id)
            .map(|(_, factor)| factor.clone())
            .collect())
    }

    async fn put_two_factor(&mut self, factor: &TwoFactorEnrollment) -> Result<(), StoreError> {
        self.state.two_factors.insert(
            (factor.account_id(), method_key(factor.method())),
            factor.clone(),
        );
        Ok(())
    }

    async fn find_invitation_by_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<Invitation>, StoreError> {
        Ok(self
            .state
            .invitations
            .values()
            .find(|inv| inv.token_digest() == digest)
            .cloned())
    }

    async fn get_invitation(&mut self, id: InvitationId) -> Result<Option<Invitation>, StoreError> {
        Ok(self.state.invitations.get(&id).cloned())
    }

    async fn put_invitation(&mut self, invitation: &Invitation) -> Result<(), StoreError> {
        if self.state.invitations.values().any(|existing| {
            existing.id() != invitation.id() && existing.token_digest() == invitation.token_digest()
        }) {
            return Err(StoreError::Conflict);
        }
        self.state
            .invitations
            .insert(invitation.id(), invitation.clone());
        Ok(())
    }

    async fn get_emergency_access(
        &mut self,
        id: EmergencyAccessId,
    ) -> Result<Option<EmergencyAccessGrant>, StoreError> {
        Ok(self.state.emergency_access.get(&id).cloned())
    }

    async fn put_emergency_access(
        &mut self,
        grant: &EmergencyAccessGrant,
    ) -> Result<(), StoreError> {
        self.state
            .emergency_access
            .insert(grant.id(), grant.clone());
        Ok(())
    }

    async fn get_machine_identity(
        &mut self,
        id: MachineIdentityId,
    ) -> Result<Option<MachineIdentity>, StoreError> {
        Ok(self.state.machine_identities.get(&id).cloned())
    }

    async fn find_machine_by_token_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<MachineIdentity>, StoreError> {
        Ok(self
            .state
            .machine_identities
            .values()
            .find(|m| m.token().is_some_and(|t| t.digest() == digest))
            .cloned())
    }

    async fn put_machine_identity(&mut self, machine: &MachineIdentity) -> Result<(), StoreError> {
        self.state
            .machine_identities
            .insert(machine.id(), machine.clone());
        Ok(())
    }

    async fn list_machine_identities(
        &mut self,
        organization_id: OrganizationId,
    ) -> Result<Vec<MachineIdentity>, StoreError> {
        Ok(self
            .state
            .machine_identities
            .values()
            .filter(|m| m.organization_id() == organization_id)
            .cloned()
            .collect())
    }

    async fn get_account_keys(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<AccountPublicKeys>, StoreError> {
        Ok(self.state.account_keys.get(&account_id).copied())
    }

    async fn put_account_keys(&mut self, keys: &AccountPublicKeys) -> Result<(), StoreError> {
        self.state.account_keys.insert(keys.account_id, *keys);
        Ok(())
    }

    async fn record_event(&mut self, event: &DomainEvent) -> Result<(), StoreError> {
        self.state.events.push(event.clone());
        Ok(())
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let Self { store, state } = *self;
        let mut guard = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = state;
        Ok(())
    }
}
