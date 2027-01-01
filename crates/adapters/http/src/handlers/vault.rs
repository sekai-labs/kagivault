//! Axum `/api/v1/vault/*`, sync, and SSE handlers.

use std::convert::Infallible;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::response::sse::{Event, KeepAlive, Sse};
use kagivault_application::ApplicationError;
use kagivault_application::vault::{
    create_collection, create_item, create_personal_vault, delete_item,
    get_travel_mode as load_travel_mode, list_collection_access_page, list_key_grants_page,
    list_org_collections_page, revoke_collection_access, set_collection_access, set_travel_mode,
    start_attachment_upload, sync_vault, update_item, upload_attachment_chunk, upload_key_grant,
};
use kagivault_domain::{
    AccountId, AttachmentId, CollectionId, ItemId, ItemScope, OrganizationId, VaultId,
};
use kagivault_protocol::vault::{
    CollectionAccessDto, CollectionAccessListResponse, CollectionDto, CollectionListResponse,
    CreateCollectionAccessRequest, CreateCollectionRequest, CreateItemRequest,
    CreatePersonalVaultRequest, KeyGrantDto, KeyGrantListResponse, StartAttachmentRequest,
    TravelModeRequest, TravelModeResponse, UpdateItemRequest, UploadAttachmentChunkRequest,
    UploadCollectionGrantRequest,
};
use kagivault_protocol::{
    CollectionRecord, Cursor, Envelope, GrantPayload, ItemRecord, Signature, SyncResponse,
    Tombstone, VaultRecord,
};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{authenticate_request, map_app_err};
use crate::handlers::list::{ListParams, list_query};
use crate::json::ApiJson;

pub(crate) async fn post_create_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreatePersonalVaultRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let id = create_personal_vault(
        &**vault_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        req.wrapped_vault_key.into_bytes(),
        req.key_version,
        req.travel_safe,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn post_create_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateCollectionRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let id = create_collection(
        &**vault_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(req.organization_id),
        req.encrypted_metadata.into_bytes(),
        req.travel_safe,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn get_org_collections(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<CollectionListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_org_collections_page(
        &**vault_factory,
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(CollectionListResponse {
        collections: page
            .items
            .into_iter()
            .map(|c| CollectionDto {
                id: c.id().as_uuid(),
                organization_id: c.organization_id().as_uuid(),
                encrypted_metadata: Envelope::new(c.encrypted_metadata().as_bytes().to_vec()),
                current_key_version: c.current_key_version(),
                travel_safe: c.is_travel_safe(),
                created_at: c.created_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn post_collection_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(collection_id): Path<Uuid>,
    ApiJson(req): ApiJson<CreateCollectionAccessRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    set_collection_access(
        &**vault_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        CollectionId::from_uuid(collection_id),
        AccountId::from_uuid(req.account_id),
        req.can_write,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_collection_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((collection_id, account_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    revoke_collection_access(
        &**vault_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        CollectionId::from_uuid(collection_id),
        AccountId::from_uuid(account_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_collection_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(collection_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<CollectionAccessListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_collection_access_page(
        &**vault_factory,
        &**org_factory,
        auth.session.account_id(),
        CollectionId::from_uuid(collection_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(CollectionAccessListResponse {
        grants: page
            .items
            .into_iter()
            .map(|g| CollectionAccessDto {
                organization_id: g.organization_id.as_uuid(),
                collection_id: g.collection_id.as_uuid(),
                account_id: g.account_id.as_uuid(),
                can_write: g.can_write,
                granted_at: g.granted_at.as_secs(),
                revoked_at: g.revoked_at.map(|t| t.as_secs()),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn post_upload_collection_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(collection_id): Path<Uuid>,
    ApiJson(req): ApiJson<UploadCollectionGrantRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let verifier = state
        .grant_verifier
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    // Resolve the collection organization inside the use case via list; read
    // from org collection metadata requires knowing org, so use the grantor's
    // stored signing key first and let the use case verify org/collection.
    let signer_keys = {
        let mut uow = state
            .uow_factory
            .begin()
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
        uow.get_account_keys(auth.session.account_id())
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
            .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?
    };
    let collection = {
        let mut uow = vault_factory
            .begin()
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
        uow.get_collection(CollectionId::from_uuid(collection_id))
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
            .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?
    };
    let id = upload_key_grant(
        &**vault_factory,
        &**org_factory,
        &**verifier,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        &signer_keys.signing_public_key,
        collection.organization_id(),
        CollectionId::from_uuid(collection_id),
        AccountId::from_uuid(req.recipient_account_id),
        req.key_version,
        req.payload.into_bytes(),
        *req.signature.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn get_collection_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(collection_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<KeyGrantListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_key_grants_page(
        &**vault_factory,
        &**org_factory,
        auth.session.account_id(),
        CollectionId::from_uuid(collection_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(KeyGrantListResponse {
        grants: page
            .items
            .into_iter()
            .map(|g| KeyGrantDto {
                id: g.id().as_uuid(),
                organization_id: g.organization_id().as_uuid(),
                collection_id: g.collection_id().as_uuid(),
                recipient_account_id: g.recipient_account_id().as_uuid(),
                grantor_account_id: g.grantor_account_id().as_uuid(),
                key_version: g.key_version(),
                payload: GrantPayload::new(g.payload().as_bytes().to_vec()),
                signature: Signature::new(*g.signature()),
                created_at: g.created_at().as_secs(),
                revoked_at: g.revoked_at().map(|t| t.as_secs()),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn post_create_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateItemRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let validator = state
        .envelope_validator
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let scope = match (req.vault_id, req.collection_id) {
        (Some(v), None) => ItemScope::Personal(VaultId::from_uuid(v)),
        (None, Some(c)) => ItemScope::Collection(CollectionId::from_uuid(c)),
        _ => return Err(map_app_err(&state, ApplicationError::Forbidden)),
    };
    let id = create_item(
        &**vault_factory,
        &**validator,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        scope,
        req.envelope.into_bytes(),
        req.wrapped_item_key.into_bytes(),
        req.key_version,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn post_update_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(item_id): Path<Uuid>,
    ApiJson(req): ApiJson<UpdateItemRequest>,
) -> Result<Json<u64>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let validator = state
        .envelope_validator
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let rev = update_item(
        &**vault_factory,
        &**validator,
        &*state.clock,
        auth.session.account_id(),
        ItemId::from_uuid(item_id),
        req.expected_revision,
        req.envelope.into_bytes(),
        req.wrapped_item_key.into_bytes(),
        req.key_version,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(rev))
}

pub(crate) async fn post_start_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<StartAttachmentRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let id = start_attachment_upload(
        &**vault_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        ItemId::from_uuid(req.item_id),
        req.total_bytes,
        req.chunk_count,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn post_upload_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(att_id): Path<Uuid>,
    ApiJson(req): ApiJson<UploadAttachmentChunkRequest>,
) -> Result<Json<bool>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let blobs = state
        .blob_store
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let finalized = upload_attachment_chunk(
        &**vault_factory,
        &**blobs,
        auth.session.account_id(),
        AttachmentId::from_uuid(att_id),
        req.sequence,
        req.is_final,
        req.ciphertext.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(finalized))
}

pub(crate) async fn post_travel_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TravelModeRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    set_travel_mode(
        &**vault_factory,
        &*state.clock,
        auth.session.account_id(),
        req.enabled,
        req.client_purge_acknowledged,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_travel_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TravelModeResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let mode = load_travel_mode(&**vault_factory, auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(TravelModeResponse {
        enabled: mode.enabled,
        client_purge_acknowledged_at: mode.client_purge_acknowledged_at.map(|t| t.as_secs()),
        updated_at: mode.updated_at.as_secs(),
    }))
}

pub(crate) async fn get_sync(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SyncResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let snap = sync_vault(&**vault_factory, &**org_factory, auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, e))?;

    let vaults = snap
        .vault
        .iter()
        .map(|v| VaultRecord {
            vault_id: v.id().as_uuid(),
            key_version: v.key_version(),
            wrapped_vault_key: Envelope::new(v.wrapped_vault_key().as_bytes().to_vec()),
            travel_safe: v.is_travel_safe(),
        })
        .collect::<Vec<_>>();
    let items = snap
        .items
        .into_iter()
        .map(|i| ItemRecord {
            item_id: i.id().as_uuid(),
            revision: i.revision(),
            key_version: i.key_version(),
            envelope: Envelope::new(i.envelope().as_bytes().to_vec()),
            wrapped_item_key: Envelope::new(i.wrapped_item_key().as_bytes().to_vec()),
        })
        .collect::<Vec<_>>();
    let collections = snap
        .collections
        .into_iter()
        .map(|c| CollectionRecord {
            collection_id: c.id().as_uuid(),
            key_version: c.current_key_version(),
            envelope: Envelope::new(c.encrypted_metadata().as_bytes().to_vec()),
        })
        .collect();
    let tombstones = snap
        .purged_item_ids
        .into_iter()
        .map(|id| Tombstone {
            entity_id: id.as_uuid(),
            revision: 1,
        })
        .collect();

    Ok(Json(SyncResponse {
        next_cursor: Cursor::from_u64(u64::try_from(items.len()).unwrap_or(0)),
        vaults,
        items,
        collections,
        tombstones,
        has_more: false,
    }))
}

pub(crate) async fn delete_vault_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(item_id): Path<Uuid>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let vault_factory = state
        .vault_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    delete_item(
        &**vault_factory,
        &*state.clock,
        auth.session.account_id(),
        ItemId::from_uuid(item_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_sync_events(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, Response> {
    let _auth = authenticate_request(&state, &headers, false).await?;
    let stream = tokio_stream::iter(vec![Ok(Event::default().event("sync").data("ready"))]);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
