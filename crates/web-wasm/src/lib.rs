//! Web Vault WASM entry.
//!
//! Keeps master password, Secret Key, recovery key, and decrypted vault items
//! strictly inside WASM memory and emits only `kagivault-protocol` DTOs.

pub mod bindings;
pub mod identity;
pub mod vault;

pub use bindings::WasmClient;
pub use identity::{IdentityApp, IdentityPage};
