//! Stable error responses.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A stable machine-readable error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request is malformed or fails validation.
    InvalidRequest,
    /// Authentication is missing or failed.
    Unauthorized,
    /// The principal may not perform the action.
    Forbidden,
    /// The target does not exist or is not visible to the principal.
    NotFound,
    /// The request conflicts with current state.
    Conflict,
    /// A rate limit was exceeded.
    RateLimited,
    /// The service is temporarily unavailable.
    Unavailable,
    /// An internal failure occurred.
    Internal,
}

/// Error payload.
///
/// The code and correlation identifier are the only fields; no error carries a
/// password, key, token, plaintext, ciphertext, or stack trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorBody {
    /// Stable error code.
    pub code: ErrorCode,
    /// Correlation identifier for support and audit lookup.
    pub correlation_id: Uuid,
}

/// Top-level error response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorResponse {
    /// The error.
    pub error: ErrorBody,
}
