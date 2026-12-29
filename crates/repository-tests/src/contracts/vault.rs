//! Behavioral contract for Vault persistence.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::ports::VaultUnitOfWorkFactory;
use kagivault_application::testing::MemoryVaultStore;
use kagivault_domain::{
    AccountId, Attachment, AttachmentId, AuditEvent, AuditEventId, AuditOutcome, Collection,
    CollectionId, ItemId, ItemScope, ItemState, KeyGrant, KeyGrantId, OpaqueRecord, OrganizationId,
    OutboxJob, OutboxJobId, PersonalVault, RekeyRequest, RekeyRequestId, RekeyState, Timestamp,
    TravelModeState, VaultId, VaultItem,
};
use uuid::Uuid;

use super::identity::ContractError;

/// A persistence backend under the Vault contract.
#[async_trait]
pub trait VaultBackend: VaultUnitOfWorkFactory {
    /// Removes all Vault state so the next case starts clean.
    async fn reset_vault(&self) -> Result<(), StoreError>;
}

#[async_trait]
impl VaultBackend for MemoryVaultStore {
    async fn reset_vault(&self) -> Result<(), StoreError> {
        self.reset();
        Ok(())
    }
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

const T0: Timestamp = Timestamp::from_secs(3_000);
const T1: Timestamp = Timestamp::from_secs(3_600);

/// Runs every Vault contract case against `backend`.
pub async fn run_vault_contract<B: VaultBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    personal_vault_collection_grants_rekey_round_trip(backend).await?;
    items_attachments_travel_mode_and_audit_outbox(backend).await?;
    Ok(())
}

async fn personal_vault_collection_grants_rekey_round_trip<B: VaultBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_vault().await?;
    let vault_id = VaultId::from_uuid(u(1_001));
    let acct_id = AccountId::from_uuid(u(1_002));
    let grantor_id = AccountId::from_uuid(u(1_003));
    let org_id = OrganizationId::from_uuid(u(1_004));
    let col_id = CollectionId::from_uuid(u(1_005));
    let grant_id = KeyGrantId::from_uuid(u(1_006));
    let rekey_id = RekeyRequestId::from_uuid(u(1_007));

    let vault = PersonalVault::create(
        vault_id,
        acct_id,
        OpaqueRecord::new(vec![1, 2, 3])?,
        1,
        true,
        T0,
    );
    let collection = Collection::restore(
        col_id,
        org_id,
        OpaqueRecord::new(vec![4, 5, 6])?,
        1,
        false,
        T0,
    )?;
    let grant = KeyGrant::restore(
        grant_id,
        org_id,
        col_id,
        acct_id,
        grantor_id,
        1,
        OpaqueRecord::new(vec![7, 8, 9])?,
        [0xAA; 64],
        T0,
        None,
    )?;
    let rekey = RekeyRequest::restore(rekey_id, col_id, 1, 2, RekeyState::Pending, T0, None);

    let mut uow = backend.begin().await?;
    uow.put_personal_vault(&vault).await?;
    uow.put_collection(&collection).await?;
    uow.put_key_grant(&grant).await?;
    uow.put_rekey_request(&rekey).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_personal_vault(vault_id).await?.as_ref() == Some(&vault),
        "personal vault get mismatch",
    )?;
    ensure(
        uow.get_personal_vault_by_account(acct_id).await?.as_ref() == Some(&vault),
        "personal vault by account mismatch",
    )?;
    ensure(
        uow.get_collection(col_id).await?.as_ref() == Some(&collection),
        "collection get mismatch",
    )?;
    ensure(
        uow.list_collections_by_org(org_id).await? == vec![collection.clone()],
        "collections by org mismatch",
    )?;
    ensure(
        uow.get_key_grant(grant_id).await?.as_ref() == Some(&grant),
        "key grant get mismatch",
    )?;
    ensure(
        uow.list_grants_for_collection(col_id).await? == vec![grant.clone()],
        "grants for collection mismatch",
    )?;
    ensure(
        uow.list_grants_for_account(acct_id).await? == vec![grant.clone()],
        "grants for account mismatch",
    )?;
    ensure(
        uow.get_active_rekey(col_id).await?.as_ref() == Some(&rekey),
        "active rekey mismatch",
    )?;

    // Verify updates (revoke grant, complete rekey, bump collection key version).
    let revoked_grant = KeyGrant::restore(
        grant_id,
        org_id,
        col_id,
        acct_id,
        grantor_id,
        1,
        OpaqueRecord::new(vec![7, 8, 9])?,
        [0xAA; 64],
        T0,
        Some(T1),
    )?;
    let completed_rekey =
        RekeyRequest::restore(rekey_id, col_id, 1, 2, RekeyState::Completed, T0, Some(T1));
    let bumped_col = Collection::restore(
        col_id,
        org_id,
        OpaqueRecord::new(vec![4, 5, 6])?,
        2,
        true,
        T0,
    )?;
    uow.put_key_grant(&revoked_grant).await?;
    uow.put_rekey_request(&completed_rekey).await?;
    uow.put_collection(&bumped_col).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_key_grant(grant_id)
            .await?
            .is_some_and(|g| g.revoked_at() == Some(T1)),
        "revoked grant mismatch",
    )?;
    ensure(
        uow.get_active_rekey(col_id)
            .await?
            .is_some_and(|r| r.state() == RekeyState::Completed && r.completed_at() == Some(T1)),
        "completed rekey mismatch",
    )?;
    ensure(
        uow.get_collection(col_id)
            .await?
            .is_some_and(|c| c.current_key_version() == 2 && c.is_travel_safe()),
        "updated collection mismatch",
    )?;
    Ok(())
}

async fn items_attachments_travel_mode_and_audit_outbox<B: VaultBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset_vault().await?;
    let vault_id = VaultId::from_uuid(u(1_101));
    let acct_id = AccountId::from_uuid(u(1_102));
    let item_id = ItemId::from_uuid(u(1_103));
    let att_id = AttachmentId::from_uuid(u(1_104));

    let item = VaultItem::restore(
        item_id,
        ItemScope::Personal(vault_id),
        OpaqueRecord::new(vec![10, 11])?,
        OpaqueRecord::new(vec![12, 13])?,
        1,
        1,
        ItemState::Active,
        T0,
    )?;
    let attachment = Attachment::restore(
        att_id,
        item_id,
        "blobs/test-key".to_owned(),
        1024,
        2,
        1,
        false,
        T0,
    );
    let travel = TravelModeState {
        account_id: acct_id,
        enabled: true,
        client_purge_acknowledged_at: None,
        updated_at: T0,
    };
    let audit = AuditEvent::record(
        AuditEventId::from_uuid(u(1_105)),
        None,
        Some(acct_id),
        None,
        "vault.item.put",
        AuditOutcome::Success,
        "ok",
        T0,
    );
    let job = OutboxJob::enqueue(
        OutboxJobId::from_uuid(u(1_106)),
        "vault.sync",
        "vault-idem-1",
        "{}",
        2,
        T0,
    )?;
    let dup_job = OutboxJob::enqueue(
        OutboxJobId::from_uuid(u(1_107)),
        "vault.sync",
        "vault-idem-1",
        "{}",
        2,
        T0,
    )?;

    let mut uow = backend.begin().await?;
    uow.put_item(&item).await?;
    uow.put_attachment(&attachment).await?;
    uow.put_travel_mode(&travel).await?;
    uow.append_audit(&audit).await?;
    uow.enqueue_outbox(&job).await?;
    uow.commit().await?;

    // Separate transaction for conflict check because PostgreSQL aborts the
    // active transaction on any SQL error.
    let mut uow = backend.begin().await?;
    ensure(
        uow.enqueue_outbox(&dup_job).await == Err(StoreError::Conflict),
        "duplicate vault outbox idempotency key must conflict",
    )?;
    drop(uow);

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_item(item_id).await?.as_ref() == Some(&item),
        "vault item get mismatch",
    )?;
    ensure(
        uow.list_items_for_scope(ItemScope::Personal(vault_id))
            .await?
            == vec![item.clone()],
        "vault items by scope mismatch",
    )?;
    ensure(
        uow.get_attachment(att_id).await?.as_ref() == Some(&attachment),
        "attachment get mismatch",
    )?;
    ensure(
        uow.get_travel_mode(acct_id).await?.as_ref() == Some(&travel),
        "travel mode get mismatch",
    )?;

    // Update item revision, finalize attachment, acknowledge travel mode.
    let updated_item = VaultItem::restore(
        item_id,
        ItemScope::Personal(vault_id),
        OpaqueRecord::new(vec![10, 11])?,
        OpaqueRecord::new(vec![12, 13])?,
        1,
        2,
        ItemState::Trashed,
        T1,
    )?;
    let finalized_att = Attachment::restore(
        att_id,
        item_id,
        "blobs/test-key".to_owned(),
        1024,
        2,
        2,
        true,
        T0,
    );
    let ack_travel = TravelModeState {
        account_id: acct_id,
        enabled: true,
        client_purge_acknowledged_at: Some(T1),
        updated_at: T1,
    };
    uow.put_item(&updated_item).await?;
    uow.put_attachment(&finalized_att).await?;
    uow.put_travel_mode(&ack_travel).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_item(item_id)
            .await?
            .is_some_and(|i| i.revision() == 2 && i.state() == ItemState::Trashed),
        "updated item mismatch",
    )?;
    ensure(
        uow.get_attachment(att_id)
            .await?
            .is_some_and(|a| a.is_finalized() && a.received_chunks() == 2),
        "finalized attachment mismatch",
    )?;
    ensure(
        uow.get_travel_mode(acct_id)
            .await?
            .is_some_and(|t| t.client_purge_acknowledged_at == Some(T1)),
        "updated travel mode mismatch",
    )?;
    Ok(())
}
