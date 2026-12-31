//! Versioned `/api/v1` wire types.
//!
//! The module carries ciphertext, opaque protocol messages, public keys,
//! signatures, identifiers, cursors, and metadata. It has no field for vault
//! plaintext, infrastructure-secret plaintext, a master password, a Secret Key,
//! a recovery key, or a decrypted item value.
//!
//! Every binary value is a base64 string using the standard alphabet with
//! padding. Public keys, signatures, and salts have fixed decoded lengths.
//! Structs deny unknown fields; an incompatible change is a new path version,
//! not a shape change on `/api/v1`.
//!
//! Session issuance types are part of the Phase 3 Identity slice, where the
//! cookie and bearer boundary is implemented. This module currently carries the
//! OPAQUE handshake transport and its non-secret metadata.

pub mod auth;
pub mod bytes;
pub mod certificate;
pub mod error;
pub mod grants;
pub mod organization;
pub mod secrets;
pub mod sync;
pub mod vault;
pub mod version;

pub use bytes::{Envelope, GrantPayload, OpaqueMessage, PublicKey, Salt, SecretString, Signature};
pub use error::{ErrorBody, ErrorCode, ErrorResponse};
pub use grants::{GrantAccepted, GrantUpload};
pub use sync::{
    CollectionRecord, Cursor, ItemRecord, SyncRequest, SyncResponse, Tombstone, VaultRecord,
};
pub use version::{CRYPTO_SUITE, PROTOCOL_VERSION, VersionResponse};
