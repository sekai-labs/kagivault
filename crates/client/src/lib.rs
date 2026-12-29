//! Client-side cryptography orchestration and origin matching for Kagivault.
//!
//! This crate depends only on `kagivault-crypto` and `kagivault-protocol`.
//! Server-side crates (`kagivault-server`, `kagivault-adapters-http`) must
//! never depend on `kagivault-client`.

pub mod auth;
pub mod kdf;
pub mod origin;
pub mod vault;

pub use auth::{ClientAuthError, PendingLogin, PendingRegistration};
pub use kagivault_protocol::PROTOCOL_VERSION;
pub use kdf::{DerivedCredentials, KdfInput};
pub use origin::{CanonicalOrigin, OriginError, OriginPolicy};
pub use vault::{
    ClientVaultError, DecryptedItemSummary, create_signed_grant, decrypt_item, encrypt_item,
    generate_password, open_signed_grant, search_items, unwrap_key, wrap_key,
};
