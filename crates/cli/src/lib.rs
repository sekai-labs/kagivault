//! Kagivault CLI client: machine-identity fetch, local decryption and process injection.

pub mod inject;
pub mod machine;

pub use inject::{run_with_injected_secrets, unlock_item};
