//! Protocol and suite advertisement.

use serde::{Deserialize, Serialize};

/// `/api/v1` protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Crypto suite identifier defined in `docs/crypto-design.md`.
pub const CRYPTO_SUITE: u8 = 1;

/// Server capabilities for a client handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionResponse {
    /// Protocol version served at this path.
    pub protocol_version: u16,
    /// Accepted crypto suite identifier.
    pub crypto_suite: u8,
}
