use kagivault_application::testing::{
    MemoryIdentityStore, MemoryOrgStore, MemorySecretsStore, MemoryVaultStore,
};
use kagivault_repository_tests::{
    run_identity_contract, run_org_contract, run_secrets_contract, run_vault_contract,
};

#[test]
fn memory_backend_satisfies_the_identity_contract() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        run_identity_contract(&store).await.unwrap();
    });
}

#[test]
fn memory_backend_satisfies_the_org_contract() {
    pollster::block_on(async {
        let store = MemoryOrgStore::new();
        run_org_contract(&store).await.unwrap();
    });
}

#[test]
fn memory_backend_satisfies_the_vault_contract() {
    pollster::block_on(async {
        let store = MemoryVaultStore::new();
        run_vault_contract(&store).await.unwrap();
    });
}

#[test]
fn memory_backend_satisfies_the_secrets_contract() {
    pollster::block_on(async {
        let store = MemorySecretsStore::new();
        run_secrets_contract(&store).await.unwrap();
    });
}
