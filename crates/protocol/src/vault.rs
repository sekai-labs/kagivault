//! Versioned `/api/v1` vault, collection, item, attachment, and Travel Mode DTOs.
//!
//! All secret payloads are `Envelope` / `GrantPayload` base64 wrappers; no
//! plaintext item or key field exists.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::Envelope;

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
