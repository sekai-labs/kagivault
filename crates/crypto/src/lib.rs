//! Provider-independent cryptographic framing for Kagivault.
//!
//! This crate implements the byte-level contracts fixed by
//! `docs/crypto-design.md`:
//!
//! - the `KGV1` envelope header, its purpose and flag encoding, and the
//!   chunk-sequence rules (`envelope`);
//! - the `KGSIG1` signature input, the HPKE grant binding, and the grant
//!   payload encoding (`labels`);
//! - typed key, scope, and object identifiers (`ids`).
//!
//! The AEAD provider is RustCrypto `chacha20poly1305` 0.11.0 for
//! XChaCha20-Poly1305. Its ChaCha20+Poly1305 implementation was reviewed by
//! NCC Group in 2020, when the audited release line was `0.3.x`; no audit of
//! `0.11.0` exists. That version-coverage gap is recorded in
//! `docs/crypto-design.md`. Other primitives remain unselected under the
//! Phase 2 audit-evidence gate.

pub mod aead;
pub mod asymmetric;
pub mod envelope;
pub mod error;
pub mod hpke;
pub mod ids;
pub mod kdf;
pub mod labels;
pub mod opaque;

pub use aead::{AeadError, AeadKey, KEY_LEN, open, open_in_place, seal, seal_prefixed};
pub use asymmetric::{AgreementKeyPair, KeyError, sign, signing_public_key, verify};
pub use envelope::{ChunkValidator, Flags, HEADER_LEN, Header, MAGIC, NONCE_LEN, Purpose, TAG_LEN};
pub use error::EnvelopeError;
pub use hpke::{GrantError, open_grant, seal_grant};
pub use ids::{KeyId, ObjectId, ScopeId};
pub use kdf::{
    DerivedKey, PasswordError, account_kek, auth_credential, factor_kek, recovery_credential,
    recovery_kek, stretch_password,
};
pub use labels::GrantBinding;
pub use opaque::{OpaqueError, OpaqueServer};
