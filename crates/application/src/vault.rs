//! Vault, collection, key grant, rekey, attachment, Travel Mode, and sync use cases.

use kagivault_domain::{
    AccountId, Attachment, AttachmentId, AuditEvent, AuditEventId, AuditOutcome, Collection,
    CollectionAccessGrant, CollectionId, ItemId, ItemScope, ItemState, KeyGrant, KeyGrantId,
    OpaqueRecord, OrgAction, OrganizationId, PersonalVault, RekeyRequest, RekeyRequestId,
    TravelModeState, VaultId, VaultItem,
};

use crate::error::ApplicationError;
use crate::organization::require_org_action;
use crate::ports::{
    BlobStorePort, Clock, EnvelopeValidatorPort, GrantVerifierPort, IdGenerator,
    OrganizationUnitOfWorkFactory, VaultUnitOfWork, VaultUnitOfWorkFactory,
};

const MAX_ITEM_ENVELOPE_BYTES: usize = 512 * 1024;
const DEFAULT_ATTACHMENT_QUOTA_BYTES: u64 = 50 * 1024 * 1024;

/// Creates a personal vault for `principal`.
pub async fn create_personal_vault(
    factory: &dyn VaultUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    wrapped_vault_key: Vec<u8>,
    key_version: u32,
    travel_safe: bool,
) -> Result<VaultId, ApplicationError> {
    let now = clock.now();
    let wrapped = OpaqueRecord::new(wrapped_vault_key)?;
    let mut uow = factory.begin().await?;
    if uow
        .get_personal_vault_by_account(principal)
        .await?
        .is_some()
    {
        return Err(ApplicationError::Conflict);
    }
    let id = VaultId::from_uuid(ids.next_uuid());
    let vault = PersonalVault::create(id, principal, wrapped, key_version, travel_safe, now);
    uow.put_personal_vault(&vault).await?;
    uow.commit().await?;
    Ok(id)
}

/// Creates an organization collection (ciphertext metadata only).
#[allow(clippy::too_many_arguments)]
pub async fn create_collection(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    org_id: OrganizationId,
    encrypted_metadata: Vec<u8>,
    travel_safe: bool,
) -> Result<CollectionId, ApplicationError> {
    require_org_action(
        org_factory,
        principal,
        org_id,
        OrgAction::ManageCollectionMetadata,
    )
    .await?;
    let now = clock.now();
    let meta = OpaqueRecord::new(encrypted_metadata)?;
    let id = CollectionId::from_uuid(ids.next_uuid());
    let col = Collection::create(id, org_id, meta, travel_safe, now);
    let mut uow = factory.begin().await?;
    uow.put_collection(&col).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(principal),
        Some(id.as_uuid().to_string()),
        "vault.collection_created",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(id)
}

/// Verifies a client-signed key grant and stores it. The server cannot
/// manufacture grants because `verifier` checks the grantor's Ed25519 signature.
#[allow(clippy::too_many_arguments)]
pub async fn upload_key_grant(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    verifier: &dyn GrantVerifierPort,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    grantor_id: AccountId,
    grantor_signing_public_key: &[u8; 32],
    org_id: OrganizationId,
    collection_id: CollectionId,
    recipient_account_id: AccountId,
    key_version: u32,
    payload: Vec<u8>,
    signature: [u8; 64],
) -> Result<KeyGrantId, ApplicationError> {
    verifier
        .verify_key_grant(
            grantor_signing_public_key,
            grantor_id.as_uuid().as_bytes(),
            &payload,
            &signature,
        )
        .map_err(|_| ApplicationError::Crypto)?;

    let now = clock.now();
    let id = KeyGrantId::from_uuid(ids.next_uuid());
    let grant = KeyGrant::issue(
        id,
        org_id,
        collection_id,
        recipient_account_id,
        grantor_id,
        key_version,
        OpaqueRecord::new(payload)?,
        signature,
        now,
    )?;

    let mut uow = factory.begin().await?;
    let col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if col.organization_id() != org_id {
        return Err(ApplicationError::NotFound);
    }
    // The grantor must be an active organization member and either an
    // administrator or a current key holder for this collection.
    let actor =
        require_org_action(org_factory, grantor_id, org_id, OrgAction::ViewOrganization).await?;
    if !actor.role().is_admin() {
        let grants = uow.list_grants_for_account(grantor_id).await?;
        if !grants
            .iter()
            .any(|g| g.is_active() && g.collection_id() == collection_id)
        {
            return Err(ApplicationError::Forbidden);
        }
    }
    // The recipient must be an active organization member.
    require_org_action(
        org_factory,
        recipient_account_id,
        org_id,
        OrgAction::ViewOrganization,
    )
    .await?;
    uow.put_key_grant(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(org_id),
        Some(grantor_id),
        Some(id.as_uuid().to_string()),
        "vault.key_grant_uploaded",
        AuditOutcome::Success,
        "",
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(grant.id())
}

/// Sets or updates a member's permission on a collection.
#[allow(clippy::too_many_arguments)]
pub async fn set_collection_access(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    collection_id: CollectionId,
    account_id: AccountId,
    can_write: bool,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        col.organization_id(),
        OrgAction::ManageCollectionMetadata,
    )
    .await?;
    require_org_action(
        org_factory,
        account_id,
        col.organization_id(),
        OrgAction::ViewOrganization,
    )
    .await?;
    let mut grant = uow
        .get_collection_access(collection_id, account_id)
        .await?
        .unwrap_or(CollectionAccessGrant {
            organization_id: col.organization_id(),
            collection_id,
            account_id,
            can_write,
            granted_at: now,
            revoked_at: None,
        });
    grant.organization_id = col.organization_id();
    grant.can_write = can_write;
    grant.granted_at = now;
    grant.revoked_at = None;
    uow.put_collection_access(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(col.organization_id()),
        Some(principal),
        Some(collection_id.as_uuid().to_string()),
        "vault.collection_access_granted",
        AuditOutcome::Success,
        format!("account={account_id:?} write={can_write}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Revokes a member's collection permission.
#[allow(clippy::too_many_arguments)]
pub async fn revoke_collection_access(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    collection_id: CollectionId,
    account_id: AccountId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        col.organization_id(),
        OrgAction::ManageCollectionMetadata,
    )
    .await?;
    let mut grant = uow
        .get_collection_access(collection_id, account_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    grant.revoke(now);
    uow.put_collection_access(&grant).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(col.organization_id()),
        Some(principal),
        Some(collection_id.as_uuid().to_string()),
        "vault.collection_access_revoked",
        AuditOutcome::Success,
        format!("account={account_id:?}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Lists collection permissions for an organization collection.
pub async fn list_collection_access(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    collection_id: CollectionId,
) -> Result<Vec<CollectionAccessGrant>, ApplicationError> {
    let mut uow = factory.begin().await?;
    let col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        col.organization_id(),
        OrgAction::ViewOrganization,
    )
    .await?;
    Ok(uow
        .list_collection_access_for_collection(collection_id)
        .await?)
}

/// Lists collections belonging to an organization for an active member.
pub async fn list_org_collections(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
) -> Result<Vec<Collection>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_collections_by_org(org_id).await?)
}

/// Lists one page of collections belonging to an organization.
pub async fn list_org_collections_page(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    org_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<Collection>, ApplicationError> {
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_collections_by_org_page(org_id, query).await?)
}

/// Lists one page of collection permissions for an organization collection.
pub async fn list_collection_access_page(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    collection_id: CollectionId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<CollectionAccessGrant>, ApplicationError> {
    let org_id = {
        let mut uow = factory.begin().await?;
        uow.get_collection(collection_id)
            .await?
            .ok_or(ApplicationError::NotFound)?
            .organization_id()
    };
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow
        .list_collection_access_for_collection_page(collection_id, query)
        .await?)
}

/// Lists one page of cryptographic key grants for a collection.
pub async fn list_key_grants_page(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    collection_id: CollectionId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<KeyGrant>, ApplicationError> {
    let org_id = {
        let mut uow = factory.begin().await?;
        uow.get_collection(collection_id)
            .await?
            .ok_or(ApplicationError::NotFound)?
            .organization_id()
    };
    require_org_action(org_factory, principal, org_id, OrgAction::ViewOrganization).await?;
    let mut uow = factory.begin().await?;
    Ok(uow
        .list_grants_for_collection_page(collection_id, query)
        .await?)
}

/// Lists cryptographic key grants for a collection visible to an org member.
pub async fn list_key_grants(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    collection_id: CollectionId,
) -> Result<Vec<KeyGrant>, ApplicationError> {
    let mut uow = factory.begin().await?;
    let col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        col.organization_id(),
        OrgAction::ViewOrganization,
    )
    .await?;
    Ok(uow.list_grants_for_collection(collection_id).await?)
}

/// Starts a collection rekey, transitioning to `WriteFreeze` if `freeze_immediately` is true.
#[allow(clippy::too_many_arguments)]
pub async fn start_rekey(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    collection_id: CollectionId,
    freeze_immediately: bool,
) -> Result<RekeyRequestId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        col.organization_id(),
        OrgAction::ManageCollectionMetadata,
    )
    .await?;
    let id = RekeyRequestId::from_uuid(ids.next_uuid());
    let mut req = RekeyRequest::start(id, collection_id, col.current_key_version(), now)?;
    if freeze_immediately {
        req.freeze_old_writes()?;
    }
    uow.put_rekey_request(&req).await?;
    uow.commit().await?;
    Ok(id)
}

/// Completes a collection rekey if at least one active key grant exists for the
/// new version (or remaining active holders > 0).
pub async fn complete_rekey(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    collection_id: CollectionId,
) -> Result<u32, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let mut col = uow
        .get_collection(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        col.organization_id(),
        OrgAction::ManageCollectionMetadata,
    )
    .await?;
    let mut req = uow
        .get_active_rekey(collection_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;

    let grants = uow.list_grants_for_collection(collection_id).await?;
    let holders = grants
        .iter()
        .filter(|g| g.is_active() && g.key_version() == req.new_version())
        .count();

    let res = req.complete(holders, now);
    // Persist Blocked state if blocked by 0 remaining holders.
    uow.put_rekey_request(&req).await?;
    if let Err(err) = res {
        uow.commit().await?;
        return Err(ApplicationError::Domain(err));
    }

    let next_ver = req.new_version();
    col.advance_key_version(next_ver)?;
    uow.put_collection(&col).await?;
    uow.append_audit(&AuditEvent::record(
        AuditEventId::from_uuid(ids.next_uuid()),
        Some(col.organization_id()),
        Some(principal),
        Some(collection_id.as_uuid().to_string()),
        "vault.collection_rekeyed",
        AuditOutcome::Success,
        format!("version={next_ver}"),
        now,
    ))
    .await?;
    uow.commit().await?;
    Ok(next_ver)
}

async fn authorize_scope_write(
    uow: &mut dyn VaultUnitOfWork,
    principal: AccountId,
    scope: ItemScope,
    key_version: u32,
) -> Result<(), ApplicationError> {
    match scope {
        ItemScope::Personal(vault_id) => {
            let vault = uow
                .get_personal_vault(vault_id)
                .await?
                .ok_or(ApplicationError::NotFound)?;
            if vault.account_id() != principal {
                return Err(ApplicationError::NotFound);
            }
        }
        ItemScope::Collection(collection_id) => {
            let col = uow
                .get_collection(collection_id)
                .await?
                .ok_or(ApplicationError::NotFound)?;
            let grants = uow.list_grants_for_account(principal).await?;
            let has_grant = grants
                .iter()
                .any(|g| g.is_active() && g.collection_id() == collection_id);
            if !has_grant {
                return Err(ApplicationError::NotFound);
            }
            let access = uow
                .get_collection_access(collection_id, principal)
                .await?
                .ok_or(ApplicationError::NotFound)?;
            if !access.is_active() || access.organization_id != col.organization_id() {
                return Err(ApplicationError::NotFound);
            }
            if !access.can_write {
                return Err(ApplicationError::Forbidden);
            }
            if let Some(rekey) = uow.get_active_rekey(collection_id).await?
                && !rekey.allows_write_version(key_version)
            {
                return Err(ApplicationError::Conflict);
            }
        }
    }
    Ok(())
}

/// Creates an encrypted vault item after validating envelope framing and scope access.
#[allow(clippy::too_many_arguments)]
pub async fn create_item(
    factory: &dyn VaultUnitOfWorkFactory,
    validator: &dyn EnvelopeValidatorPort,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    scope: ItemScope,
    envelope: Vec<u8>,
    wrapped_item_key: Vec<u8>,
    key_version: u32,
) -> Result<ItemId, ApplicationError> {
    validator
        .validate_envelope(&envelope, MAX_ITEM_ENVELOPE_BYTES)
        .map_err(|_| ApplicationError::Crypto)?;
    let env_rec = OpaqueRecord::new(envelope)?;
    let key_rec = OpaqueRecord::new(wrapped_item_key)?;
    let now = clock.now();

    let mut uow = factory.begin().await?;
    authorize_scope_write(&mut *uow, principal, scope, key_version).await?;
    let id = ItemId::from_uuid(ids.next_uuid());
    let item = VaultItem::create(id, scope, env_rec, key_rec, key_version, now);
    uow.put_item(&item).await?;
    uow.commit().await?;
    Ok(id)
}

/// Updates an item's ciphertext with optimistic revision checking.
#[allow(clippy::too_many_arguments)]
pub async fn update_item(
    factory: &dyn VaultUnitOfWorkFactory,
    validator: &dyn EnvelopeValidatorPort,
    clock: &dyn Clock,
    principal: AccountId,
    item_id: ItemId,
    expected_revision: u64,
    envelope: Vec<u8>,
    wrapped_item_key: Vec<u8>,
    key_version: u32,
) -> Result<u64, ApplicationError> {
    validator
        .validate_envelope(&envelope, MAX_ITEM_ENVELOPE_BYTES)
        .map_err(|_| ApplicationError::Crypto)?;
    let env_rec = OpaqueRecord::new(envelope)?;
    let key_rec = OpaqueRecord::new(wrapped_item_key)?;
    let now = clock.now();

    let mut uow = factory.begin().await?;
    let mut item = uow
        .get_item(item_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    authorize_scope_write(&mut *uow, principal, item.scope(), key_version).await?;
    item.update_ciphertext(expected_revision, env_rec, key_rec, key_version, now)?;
    let next_rev = item.revision();
    uow.put_item(&item).await?;
    uow.commit().await?;
    Ok(next_rev)
}

/// Starts a resumable encrypted attachment upload.
#[allow(clippy::too_many_arguments)]
pub async fn start_attachment_upload(
    factory: &dyn VaultUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    item_id: ItemId,
    total_bytes: u64,
    chunk_count: u64,
) -> Result<AttachmentId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let item = uow
        .get_item(item_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    authorize_scope_write(&mut *uow, principal, item.scope(), item.key_version()).await?;

    let id = AttachmentId::from_uuid(ids.next_uuid());
    let blob_key = format!("att/{}/{}", item_id.as_uuid(), id.as_uuid());
    let att = Attachment::start(
        id,
        item_id,
        blob_key,
        total_bytes,
        chunk_count,
        DEFAULT_ATTACHMENT_QUOTA_BYTES,
        now,
    )?;
    uow.put_attachment(&att).await?;
    uow.commit().await?;
    Ok(id)
}

/// Uploads the next contiguous encrypted chunk for an attachment.
pub async fn upload_attachment_chunk(
    factory: &dyn VaultUnitOfWorkFactory,
    blobs: &dyn BlobStorePort,
    principal: AccountId,
    attachment_id: AttachmentId,
    sequence: u64,
    is_final: bool,
    ciphertext_chunk: &[u8],
) -> Result<bool, ApplicationError> {
    let mut uow = factory.begin().await?;
    let mut att = uow
        .get_attachment(attachment_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let item = uow
        .get_item(att.item_id())
        .await?
        .ok_or(ApplicationError::NotFound)?;
    authorize_scope_write(&mut *uow, principal, item.scope(), item.key_version()).await?;

    if ciphertext_chunk.is_empty() || ciphertext_chunk.len() > 64 * 1024 {
        return Err(ApplicationError::Domain(
            kagivault_domain::DomainError::InvalidPersistedState {
                entity: "attachment chunk",
            },
        ));
    }
    att.record_chunk(sequence, is_final)?;
    blobs
        .put_chunk(att.blob_key(), sequence, ciphertext_chunk)
        .await?;
    let finalized = att.is_finalized();
    uow.put_attachment(&att).await?;
    uow.commit().await?;
    Ok(finalized)
}

/// Enables or disables Travel Mode for `principal`, recording client purge acknowledgement.
pub async fn set_travel_mode(
    factory: &dyn VaultUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    enabled: bool,
    client_purge_acknowledged: bool,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    if enabled && !client_purge_acknowledged {
        // Activation only completes after the client confirms local purge.
        return Err(ApplicationError::Forbidden);
    }
    let state = TravelModeState {
        account_id: principal,
        enabled,
        client_purge_acknowledged_at: if enabled { Some(now) } else { None },
        updated_at: now,
    };
    uow.put_travel_mode(&state).await?;
    uow.commit().await?;
    Ok(())
}

/// Returns the account's Travel Mode state (disabled when never set).
pub async fn get_travel_mode(
    factory: &dyn VaultUnitOfWorkFactory,
    principal: AccountId,
) -> Result<TravelModeState, ApplicationError> {
    let mut uow = factory.begin().await?;
    Ok(uow
        .get_travel_mode(principal)
        .await?
        .unwrap_or(TravelModeState {
            account_id: principal,
            enabled: false,
            client_purge_acknowledged_at: None,
            updated_at: kagivault_domain::Timestamp::from_secs(0),
        }))
}

/// Incremental sync snapshot returned to `principal`, respecting Travel Mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSnapshot {
    /// The principal's personal vault when visible under Travel Mode.
    pub vault: Option<PersonalVault>,
    pub items: Vec<VaultItem>,
    pub purged_item_ids: Vec<ItemId>,
    pub collections: Vec<Collection>,
}

/// Permanently removes an item's ciphertext, leaving a sync tombstone.
pub async fn delete_item(
    factory: &dyn VaultUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    item_id: ItemId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let mut item = uow
        .get_item(item_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    authorize_scope_write(&mut *uow, principal, item.scope(), item.key_version()).await?;
    item.purge(now)?;
    uow.put_item(&item).await?;
    uow.commit().await?;
    Ok(())
}

/// Returns accessible items and collections for `principal`, withholding
/// non-`travel_safe` vaults/collections when Travel Mode is enabled.
pub async fn sync_vault(
    factory: &dyn VaultUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
) -> Result<SyncSnapshot, ApplicationError> {
    let mut uow = factory.begin().await?;
    let travel_enabled = uow
        .get_travel_mode(principal)
        .await?
        .is_some_and(|t| t.enabled);

    let mut items = Vec::new();
    let mut purged_item_ids = Vec::new();
    let mut collections = Vec::new();
    let mut visible_vault = None;

    if let Some(vault) = uow.get_personal_vault_by_account(principal).await?
        && (!travel_enabled || vault.is_travel_safe())
    {
        visible_vault = Some(vault.clone());
        for item in uow
            .list_items_for_scope(ItemScope::Personal(vault.id()))
            .await?
        {
            if item.state() == ItemState::Purged {
                purged_item_ids.push(item.id());
            } else {
                items.push(item);
            }
        }
    }

    let grants = uow.list_grants_for_account(principal).await?;
    for grant in grants
        .into_iter()
        .filter(kagivault_domain::KeyGrant::is_active)
    {
        if let Some(col) = uow.get_collection(grant.collection_id()).await?
            && (!travel_enabled || col.is_travel_safe())
            && !collections.iter().any(|c: &Collection| c.id() == col.id())
        {
            // Membership and explicit collection permission are both required.
            let member_ok = require_org_action(
                org_factory,
                principal,
                col.organization_id(),
                OrgAction::ViewOrganization,
            )
            .await
            .is_ok();
            let access_ok = uow
                .get_collection_access(col.id(), principal)
                .await?
                .is_some_and(|a| a.is_active());
            if member_ok && access_ok {
                collections.push(col.clone());
                for item in uow
                    .list_items_for_scope(ItemScope::Collection(col.id()))
                    .await?
                {
                    if item.state() == ItemState::Purged {
                        purged_item_ids.push(item.id());
                    } else {
                        items.push(item);
                    }
                }
            }
        }
    }

    Ok(SyncSnapshot {
        vault: visible_vault,
        items,
        purged_item_ids,
        collections,
    })
}
