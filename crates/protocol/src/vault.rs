//! Versioned `/api/v1` vault, collection, item, attachment, and Travel Mode DTOs.
//!
//! All secret payloads are `Envelope` / `GrantPayload` base64 wrappers; no
//! plaintext item or key field exists.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::{Envelope, GrantPayload, Signature};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePersonalVaultRequest {
    pub wrapped_vault_key: Envelope,
    pub key_version: u32,
    pub travel_safe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCollectionRequest {
    pub organization_id: Uuid,
    pub encrypted_metadata: Envelope,
    pub travel_safe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateItemRequest {
    pub vault_id: Option<Uuid>,
    pub collection_id: Option<Uuid>,
    pub envelope: Envelope,
    pub wrapped_item_key: Envelope,
    pub key_version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateItemRequest {
    pub expected_revision: u64,
    pub envelope: Envelope,
    pub wrapped_item_key: Envelope,
    pub key_version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TravelModeRequest {
    pub enabled: bool,
    pub client_purge_acknowledged: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartAttachmentRequest {
    pub item_id: Uuid,
    pub total_bytes: u64,
    pub chunk_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadAttachmentChunkRequest {
    pub sequence: u64,
    pub is_final: bool,
    pub ciphertext: Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCollectionAccessRequest {
    pub account_id: Uuid,
    pub can_write: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionAccessDto {
    pub organization_id: Uuid,
    pub collection_id: Uuid,
    pub account_id: Uuid,
    pub can_write: bool,
    pub granted_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionAccessListResponse {
    pub grants: Vec<CollectionAccessDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadCollectionGrantRequest {
    pub recipient_account_id: Uuid,
    pub key_version: u32,
    pub payload: GrantPayload,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionDto {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub encrypted_metadata: Envelope,
    pub current_key_version: u32,
    pub travel_safe: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionListResponse {
    pub collections: Vec<CollectionDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyGrantDto {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub collection_id: Uuid,
    pub recipient_account_id: Uuid,
    pub grantor_account_id: Uuid,
    pub key_version: u32,
    pub payload: GrantPayload,
    pub signature: Signature,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyGrantListResponse {
    pub grants: Vec<KeyGrantDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TravelModeResponse {
    pub enabled: bool,
    pub client_purge_acknowledged_at: Option<i64>,
    pub updated_at: i64,
}
