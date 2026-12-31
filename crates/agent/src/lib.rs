//! Kagivault certificate agent: atomic file installation, reload with rollback,
//! and ACME DNS-01 issuance through Cloudflare.

pub mod atomic;
pub mod dns;

pub use atomic::{AgentError, atomic_write, install_files};
pub use dns::{CloudflareDns, DnsProvider};
