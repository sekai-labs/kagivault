//! Kagivault standalone CA service (`kagivault-ca`).
//!
//! Runs as an isolated container holding only the Intermediate CA key and
//! public Root CA certificate (`root_ca.key` remains offline).

pub mod api;
pub mod config;
pub mod error;
pub mod init;
pub mod policy;
pub mod signer;
pub mod store;
