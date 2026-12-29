//! Key grant upload and acknowledgement.
//!
//! The payload and signature are opaque to the transport. The server verifies
//! the signature and the binding structure without learning the granted key.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::{GrantPayload, Signature};

/// An uploaded signed grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantUpload {
    /// Fixed binary grant payload.
    pub payload: GrantPayload,
    /// Ed25519 signature over the `KGSIG1` input.
    pub signature: Signature,
}

/// Acknowledgement of a stored grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantAccepted {
    /// Server-assigned grant identifier.
    pub grant_id: Uuid,
}
