//! In-memory repository implementations for deterministic unit and contract tests.

pub mod certificate;
pub mod identity;
pub mod org;
pub mod secrets;
pub mod vault;

pub use certificate::MemoryCertificateStore;
pub use identity::MemoryIdentityStore;
pub use org::MemoryOrgStore;
pub use secrets::MemorySecretsStore;
pub use vault::MemoryVaultStore;
