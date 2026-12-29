//! Behavioral contract tests for repository traits across backends.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::testing::{MemoryIdentityStore, MemoryOrgStore};

pub mod contracts;

pub use contracts::identity::{ContractError, IdentityBackend, run_identity_contract};
pub use contracts::organization::{OrgBackend, run_org_contract};
pub use contracts::secrets::{SecretsBackend, run_secrets_contract};
pub use contracts::vault::{VaultBackend, run_vault_contract};

#[async_trait]
impl IdentityBackend for MemoryIdentityStore {
    async fn reset(&self) -> Result<(), StoreError> {
        self.reset();
        Ok(())
    }
}

#[async_trait]
impl OrgBackend for MemoryOrgStore {
    async fn reset_org(&self) -> Result<(), StoreError> {
        self.reset();
        Ok(())
    }
}
