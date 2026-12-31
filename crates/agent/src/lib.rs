//! Kagivault certificate agent: atomic file installation, reload with rollback,
//! and ACME DNS-01 issuance through Cloudflare.

pub mod acme;
pub mod atomic;
pub mod ca_client;
pub mod dns;

pub use acme::{AcmeConfig, IssuedCertificate, issue_certificate};
pub use atomic::{AgentError, atomic_write, install_files};
pub use ca_client::{CaEnrollConfig, enroll_once, needs_renewal};
pub use dns::{CloudflareDns, DnsProvider};
