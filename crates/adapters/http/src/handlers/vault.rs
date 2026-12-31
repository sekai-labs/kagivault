//! Axum `/api/v1/vault/*`, sync, and SSE handlers.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::response::sse::{Event, KeepAlive, Sse};
use kagivault_application::ApplicationError;
use kagivault_application::vault::{
    create_collection, create_item, create_personal_vault, delete_item, set_travel_mode,
    start_attachment_upload, sync_vault, update_item, upload_attachment_chunk,
};
use kagivault_domain::{AttachmentId, CollectionId, ItemId, ItemScope, OrganizationId, VaultId};
use kagivault_protocol::vault::{
    CreateCollectionRequest, CreateItemRequest, CreatePersonalVaultRequest, StartAttachmentRequest,
    TravelModeRequest, UpdateItemRequest, UploadAttachmentChunkRequest,
};
use kagivault_protocol::{
    CollectionRecord, Cursor, Envelope, ItemRecord, SyncResponse, Tombstone, VaultRecord,
};

use crate::json::ApiJson;
use std::convert::Infallible;
use uuid::Uuid;

use crate::AppState;
use crate::auth::{authenticate_request, map_app_err};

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
