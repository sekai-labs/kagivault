//! Versioned `/api/v1` infrastructure secrets, machine grant, and rotation DTOs.
//!
//! Secret content is carried exclusively as `Envelope` ciphertext; no
//! plaintext secret field exists.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::{Envelope, GrantPayload, Signature};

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
