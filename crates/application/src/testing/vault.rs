//! In-memory Vault store for deterministic unit tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kagivault_domain::{
    AccountId, Attachment, AttachmentId, AuditEvent, Collection, CollectionAccessGrant,
    CollectionId, ItemId, ItemScope, KeyGrant, KeyGrantId, OrganizationId, OutboxJob,
    PersonalVault, RekeyRequest, TravelModeState, VaultId, VaultItem,
};

use crate::StoreError;
use crate::ports::{VaultUnitOfWork, VaultUnitOfWorkFactory};

#[derive(Clone, Debug, Default)]
struct VaultState {
    vaults: BTreeMap<VaultId, PersonalVault>,
    collections: BTreeMap<CollectionId, Collection>,
    grants: BTreeMap<KeyGrantId, KeyGrant>,
    collection_access: BTreeMap<(CollectionId, AccountId), CollectionAccessGrant>,
    rekeys: BTreeMap<CollectionId, RekeyRequest>,
    items: BTreeMap<ItemId, VaultItem>,
    attachments: BTreeMap<AttachmentId, Attachment>,
    travel_modes: BTreeMap<AccountId, TravelModeState>,
    outbox_keys: BTreeMap<String, OutboxJob>,
}

/// In-memory factory implementing `VaultUnitOfWorkFactory`.
#[derive(Clone, Debug, Default)]
pub struct MemoryVaultStore {
    state: Arc<Mutex<VaultState>>,
}

impl MemoryVaultStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = VaultState::default();
    }
}

#[async_trait]
impl VaultUnitOfWorkFactory for MemoryVaultStore {
    async fn begin(&self) -> Result<Box<dyn VaultUnitOfWork>, StoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Ok(Box::new(MemoryVaultUow {
            store: Arc::clone(&self.state),
            state,
        }))
    }
}

struct MemoryVaultUow {
    store: Arc<Mutex<VaultState>>,
    state: VaultState,
}

#[async_trait]
impl VaultUnitOfWork for MemoryVaultUow {
    async fn get_personal_vault(
        &mut self,
        id: VaultId,
    ) -> Result<Option<PersonalVault>, StoreError> {
        Ok(self.state.vaults.get(&id).cloned())
    }

    async fn get_personal_vault_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<PersonalVault>, StoreError> {
        Ok(self
            .state
            .vaults
            .values()
            .find(|v| v.account_id() == account_id)
            .cloned())
    }

    async fn put_personal_vault(&mut self, vault: &PersonalVault) -> Result<(), StoreError> {
        self.state.vaults.insert(vault.id(), vault.clone());
        Ok(())
    }

    async fn get_collection(&mut self, id: CollectionId) -> Result<Option<Collection>, StoreError> {
        Ok(self.state.collections.get(&id).cloned())
    }

    async fn list_collections_by_org(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Collection>, StoreError> {
        Ok(self
            .state
            .collections
            .values()
            .filter(|c| c.organization_id() == org_id)
            .cloned()
            .collect())
    }

    async fn put_collection(&mut self, collection: &Collection) -> Result<(), StoreError> {
        self.state
            .collections
            .insert(collection.id(), collection.clone());
        Ok(())
    }

    async fn get_key_grant(&mut self, id: KeyGrantId) -> Result<Option<KeyGrant>, StoreError> {
        Ok(self.state.grants.get(&id).cloned())
    }

    async fn list_grants_for_collection(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Vec<KeyGrant>, StoreError> {
        Ok(self
            .state
            .grants
            .values()
            .filter(|g| g.collection_id() == collection_id)
            .cloned()
            .collect())
    }

    async fn list_grants_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<KeyGrant>, StoreError> {
        Ok(self
            .state
            .grants
            .values()
            .filter(|g| g.recipient_account_id() == account_id)
            .cloned()
            .collect())
    }

    async fn put_key_grant(&mut self, grant: &KeyGrant) -> Result<(), StoreError> {
        self.state.grants.insert(grant.id(), grant.clone());
        Ok(())
    }

    async fn get_collection_access(
        &mut self,
        collection_id: CollectionId,
        account_id: AccountId,
    ) -> Result<Option<CollectionAccessGrant>, StoreError> {
        Ok(self
            .state
            .collection_access
            .get(&(collection_id, account_id))
            .copied())
    }

    async fn put_collection_access(
        &mut self,
        grant: &CollectionAccessGrant,
    ) -> Result<(), StoreError> {
        self.state
            .collection_access
            .insert((grant.collection_id, grant.account_id), *grant);
        Ok(())
    }

    async fn list_collection_access_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        Ok(self
            .state
            .collection_access
            .values()
            .filter(|g| g.account_id == account_id)
            .copied()
            .collect())
    }

    async fn list_collection_access_for_collection(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        Ok(self
            .state
            .collection_access
            .values()
            .filter(|g| g.collection_id == collection_id)
            .copied()
            .collect())
    }

    async fn get_active_rekey(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Option<RekeyRequest>, StoreError> {
        Ok(self.state.rekeys.get(&collection_id).cloned())
    }

    async fn put_rekey_request(&mut self, req: &RekeyRequest) -> Result<(), StoreError> {
        self.state.rekeys.insert(req.collection_id(), req.clone());
        Ok(())
    }

    async fn get_item(&mut self, id: ItemId) -> Result<Option<VaultItem>, StoreError> {
        Ok(self.state.items.get(&id).cloned())
    }

    async fn list_items_for_scope(
        &mut self,
        scope: ItemScope,
    ) -> Result<Vec<VaultItem>, StoreError> {
        Ok(self
            .state
            .items
            .values()
            .filter(|i| i.scope() == scope)
            .cloned()
            .collect())
    }

    async fn put_item(&mut self, item: &VaultItem) -> Result<(), StoreError> {
        self.state.items.insert(item.id(), item.clone());
        Ok(())
    }

    async fn get_attachment(&mut self, id: AttachmentId) -> Result<Option<Attachment>, StoreError> {
        Ok(self.state.attachments.get(&id).cloned())
    }

    async fn put_attachment(&mut self, attachment: &Attachment) -> Result<(), StoreError> {
        self.state
            .attachments
            .insert(attachment.id(), attachment.clone());
        Ok(())
    }

    async fn get_travel_mode(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<TravelModeState>, StoreError> {
        Ok(self.state.travel_modes.get(&account_id).copied())
    }

    async fn put_travel_mode(&mut self, state: &TravelModeState) -> Result<(), StoreError> {
        self.state.travel_modes.insert(state.account_id, *state);
        Ok(())
    }

    async fn append_audit(&mut self, _event: &AuditEvent) -> Result<(), StoreError> {
        Ok(())
    }

    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        if self.state.outbox_keys.contains_key(job.idempotency_key()) {
            return Err(StoreError::Conflict);
        }
        self.state
            .outbox_keys
            .insert(job.idempotency_key().to_owned(), job.clone());
        Ok(())
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let Self { store, state } = *self;
        *store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
        Ok(())
    }
}
