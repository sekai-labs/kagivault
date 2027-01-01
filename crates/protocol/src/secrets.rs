//! Versioned `/api/v1` infrastructure secrets, machine grant, and rotation DTOs.
//!
//! Secret content is carried exclusively as `Envelope` ciphertext; no
//! plaintext secret field exists.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::{Envelope, GrantPayload, PublicKey, Signature};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateProjectRequest {
    pub organization_id: Uuid,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateEnvironmentRequest {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishSecretVersionRequest {
    pub name: String,
    pub envelope: Envelope,
    pub wrapped_version_key: Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishSecretVersionResponse {
    pub secret_id: Uuid,
    pub version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackSecretRequest {
    pub target_version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantMachineEnvironmentRequest {
    pub machine_identity_id: Uuid,
    pub payload: GrantPayload,
    pub signature: Signature,
    pub ttl_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptedSecretDto {
    pub secret_id: Uuid,
    pub name: String,
    pub version: u32,
    pub envelope: Envelope,
    pub wrapped_version_key: Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetRotationScheduleRequest {
    pub interval_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectDto {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectListResponse {
    pub projects: Vec<ProjectDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentDto {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentListResponse {
    pub environments: Vec<EnvironmentDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretSummaryDto {
    pub secret_id: Uuid,
    pub environment_id: Uuid,
    pub name: String,
    pub current_version: u32,
    pub latest_version: u32,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretListResponse {
    pub secrets: Vec<SecretSummaryDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretVersionDto {
    pub secret_id: Uuid,
    pub version: u32,
    pub envelope: Envelope,
    pub wrapped_version_key: Envelope,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretVersionListResponse {
    pub versions: Vec<SecretVersionDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentAccessRequest {
    pub account_id: Uuid,
    pub can_read: bool,
    pub can_write: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentAccessDto {
    pub environment_id: Uuid,
    pub account_id: Uuid,
    pub can_read: bool,
    pub can_write: bool,
    pub granted_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentAccessListResponse {
    pub grants: Vec<EnvironmentAccessDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineEnvironmentGrantDto {
    pub id: Uuid,
    pub machine_identity_id: Uuid,
    pub environment_id: Uuid,
    pub signer_account_id: Uuid,
    pub payload: GrantPayload,
    pub signature: Signature,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineEnvironmentGrantListResponse {
    pub grants: Vec<MachineEnvironmentGrantDto>,
    pub next_cursor: Option<String>,
}

/// Response for a machine identity reading an environment.
///
/// Carries the signed HPKE grant payload (so the client can verify the
/// signer and open the environment key locally) plus encrypted versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineEnvironmentResponse {
    pub grant_id: Uuid,
    pub signer_account_id: Uuid,
    pub signer_signing_public_key: Option<PublicKey>,
    pub payload: GrantPayload,
    pub signature: Signature,
    pub secrets: Vec<EncryptedSecretDto>,
}
