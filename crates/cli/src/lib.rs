//! Kagivault CLI client: local decryption and process secret injection.

pub mod inject;

pub use inject::{run_with_injected_secrets, unlock_item};
