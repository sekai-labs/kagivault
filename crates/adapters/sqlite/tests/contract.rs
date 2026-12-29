use async_trait::async_trait;
use kagivault_adapter_sqlite::SqliteStore;
use kagivault_application::ports::{
    OrganizationUnitOfWork, OrganizationUnitOfWorkFactory, SecretsUnitOfWork,
    SecretsUnitOfWorkFactory, VaultUnitOfWork, VaultUnitOfWorkFactory,
};
use kagivault_application::{IdentityUnitOfWork, IdentityUnitOfWorkFactory, StoreError};
use kagivault_repository_tests::{
    IdentityBackend, OrgBackend, SecretsBackend, VaultBackend, run_identity_contract,
    run_org_contract, run_secrets_contract, run_vault_contract,
};

struct ContractStore(SqliteStore);

#[async_trait]
impl IdentityUnitOfWorkFactory for ContractStore {
    async fn begin(&self) -> Result<Box<dyn IdentityUnitOfWork>, StoreError> {
        IdentityUnitOfWorkFactory::begin(&self.0).await
    }
}

#[async_trait]
impl OrganizationUnitOfWorkFactory for ContractStore {
    async fn begin(&self) -> Result<Box<dyn OrganizationUnitOfWork>, StoreError> {
        OrganizationUnitOfWorkFactory::begin(&self.0).await
    }
}

#[async_trait]
impl VaultUnitOfWorkFactory for ContractStore {
    async fn begin(&self) -> Result<Box<dyn VaultUnitOfWork>, StoreError> {
        VaultUnitOfWorkFactory::begin(&self.0).await
    }
}

#[async_trait]
impl SecretsUnitOfWorkFactory for ContractStore {
    async fn begin(&self) -> Result<Box<dyn SecretsUnitOfWork>, StoreError> {
        SecretsUnitOfWorkFactory::begin(&self.0).await
    }
}

#[async_trait]
impl IdentityBackend for ContractStore {
    async fn reset(&self) -> Result<(), StoreError> {
        self.0.clear().await
    }
}

#[async_trait]
impl OrgBackend for ContractStore {
    async fn reset_org(&self) -> Result<(), StoreError> {
        self.0.clear_org().await
    }
}

#[async_trait]
impl VaultBackend for ContractStore {
    async fn reset_vault(&self) -> Result<(), StoreError> {
        self.0.clear_vault().await
    }
}

#[async_trait]
impl SecretsBackend for ContractStore {
    async fn reset_secrets(&self) -> Result<(), StoreError> {
        self.0.clear_secrets().await
    }
}

#[tokio::test]
async fn sqlite_satisfies_the_identity_contract() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kagivault.db");
    let url = format!("sqlite://{}", path.display());
    let store = SqliteStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let cs = ContractStore(store);
    run_identity_contract(&cs).await.unwrap();
    run_org_contract(&cs).await.unwrap();
    run_vault_contract(&cs).await.unwrap();
    run_secrets_contract(&cs).await.unwrap();
}
