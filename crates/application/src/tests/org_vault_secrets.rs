//! Unit tests for Organization, Vault, and Infrastructure Secrets use cases.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use kagivault_domain::{
    AccountId, DisplayName, Email, ItemScope, OrganizationId, OrganizationRole, PolicyKind,
    Seconds, Timestamp, TokenScope,
};
use uuid::Uuid;

use super::identity::{FakeEntropy, FakeHasher, FixedClock, SeqIds, account_id};
use crate::ApplicationError;
use crate::identity::{create_machine_identity, issue_machine_token};
use crate::organization::{
    accept_org_invitation, add_group_member, create_group, create_organization, invite_org_member,
    list_org_audit, offboard_member, process_next_outbox_job, set_org_policy,
};
use crate::ports::{
    BlobStorePort, CollectionRekeyHook, CryptoPortError, EnvelopeValidatorPort, GrantVerifierPort,
    OrganizationUnitOfWorkFactory,
};
use crate::secrets::{
    create_environment, create_project, grant_machine_environment, publish_secret_version,
    read_environment_secrets_for_machine, rollback_secret, set_rotation_schedule,
};
use crate::testing::{MemoryIdentityStore, MemoryOrgStore, MemorySecretsStore, MemoryVaultStore};
use crate::vault::{
    complete_rekey, create_collection, create_item, create_personal_vault, set_collection_access,
    set_travel_mode, start_attachment_upload, start_rekey, sync_vault, update_item,
    upload_attachment_chunk, upload_key_grant,
};

struct FixedRekeyHook(usize);

#[async_trait]
impl CollectionRekeyHook for FixedRekeyHook {
    async fn remaining_grant_holders(
        &self,
        _organization_id: OrganizationId,
        _removed_account_id: AccountId,
    ) -> Result<usize, crate::ports::StoreError> {
        Ok(self.0)
    }
}

#[test]
fn org_lifecycle_invite_group_policy_offboarding_and_outbox() {
    pollster::block_on(async {
        let id_store = MemoryIdentityStore::new();
        let org_store = MemoryOrgStore::new();
        let clock = FixedClock(Timestamp::from_secs(2_000));
        let ids = SeqIds::new();
        let entropy = FakeEntropy::new();
        let hasher = FakeHasher;

        let owner = account_id();
        let member = AccountId::from_uuid(Uuid::from_u128(777));
        let member_email = Email::parse("member@example.com").unwrap();

        let org_id = create_organization(
            &org_store,
            &clock,
            &ids,
            owner,
            DisplayName::parse("Acme").unwrap(),
        )
        .await
        .unwrap();

        let (_inv_id, raw_tok) = invite_org_member(
            &org_store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            owner,
            org_id,
            member_email.clone(),
            OrganizationRole::Member,
            Seconds::from_secs(3600),
        )
        .await
        .unwrap();

        accept_org_invitation(
            &org_store,
            &clock,
            &ids,
            &hasher,
            member,
            &member_email,
            &raw_tok,
        )
        .await
        .unwrap();

        let group_id = create_group(
            &org_store,
            &clock,
            &ids,
            owner,
            org_id,
            DisplayName::parse("Engineering").unwrap(),
        )
        .await
        .unwrap();
        add_group_member(&org_store, &clock, owner, org_id, group_id, member)
            .await
            .unwrap();

        // Member cannot set policy (Forbidden), outsider gets NotFound
        assert_eq!(
            set_org_policy(
                &org_store,
                &clock,
                &ids,
                member,
                org_id,
                PolicyKind::RequireTwoFactor,
                true,
                "{}".to_owned(),
            )
            .await
            .unwrap_err(),
            ApplicationError::Forbidden
        );
        let outsider = AccountId::from_uuid(Uuid::from_u128(888));
        assert_eq!(
            list_org_audit(&org_store, outsider, org_id, 10)
                .await
                .unwrap_err(),
            ApplicationError::NotFound
        );

        // Offboarding blocks when remaining grant holders == 0
        assert!(
            offboard_member(
                &org_store,
                &id_store,
                &FixedRekeyHook(0),
                &clock,
                &ids,
                owner,
                org_id,
                member,
                "member@example.com",
            )
            .await
            .is_err()
        );

        // Offboarding succeeds when remaining grant holders >= 1 and enqueues outbox job
        offboard_member(
            &org_store,
            &id_store,
            &FixedRekeyHook(1),
            &clock,
            &ids,
            owner,
            org_id,
            member,
            "member@example.com",
        )
        .await
        .unwrap();

        let audit = list_org_audit(&org_store, owner, org_id, 50).await.unwrap();
        assert!(audit.len() >= 4);

        let processed = process_next_outbox_job(
            &org_store,
            &clock,
            "worker-1",
            Seconds::from_secs(30),
            Seconds::from_secs(10),
            |_job| async { Ok(()) },
        )
        .await
        .unwrap();
        assert!(processed);

        let uow = org_store.begin().await.unwrap();
        drop(uow);
    });
}

// --- Phase 5 Vault/Grants/Rekey/TravelMode tests ---

struct FakeGrantVerifier;
impl GrantVerifierPort for FakeGrantVerifier {
    fn verify_key_grant(
        &self,
        _signer_public_key: &[u8; 32],
        _signer_id: &[u8; 16],
        _payload: &[u8],
        _signature: &[u8; 64],
    ) -> Result<(), CryptoPortError> {
        Ok(())
    }
}

struct FakeEnvelopeValidator;
impl EnvelopeValidatorPort for FakeEnvelopeValidator {
    fn validate_envelope(&self, envelope: &[u8], max_bytes: usize) -> Result<(), CryptoPortError> {
        if envelope.is_empty() || envelope.len() > max_bytes {
            Err(CryptoPortError::InvalidInput)
        } else {
            Ok(())
        }
    }
}

#[derive(Default)]
struct MemoryBlobStore(Mutex<BTreeMap<String, Vec<u8>>>);
#[async_trait]
impl BlobStorePort for MemoryBlobStore {
    async fn put_chunk(
        &self,
        blob_key: &str,
        _seq: u64,
        data: &[u8],
    ) -> Result<(), crate::ports::StoreError> {
        self.0
            .lock()
            .unwrap()
            .entry(blob_key.to_owned())
            .or_default()
            .extend_from_slice(data);
        Ok(())
    }
    async fn get_blob(&self, blob_key: &str) -> Result<Vec<u8>, crate::ports::StoreError> {
        self.0
            .lock()
            .unwrap()
            .get(blob_key)
            .cloned()
            .ok_or(crate::ports::StoreError::Unavailable)
    }
    async fn delete_blob(&self, blob_key: &str) -> Result<(), crate::ports::StoreError> {
        self.0.lock().unwrap().remove(blob_key);
        Ok(())
    }
}

#[test]
fn vault_grants_rekey_attachments_and_travel_mode_flow() {
    pollster::block_on(async {
        let store = MemoryVaultStore::new();
        let org_store = MemoryOrgStore::new();
        let blobs = MemoryBlobStore::default();
        let clock = FixedClock(Timestamp::from_secs(3_000));
        let ids = SeqIds::new();
        let alice = account_id();
        let bob = AccountId::from_uuid(Uuid::from_u128(555));
        let org_id = create_organization(
            &org_store,
            &clock,
            &ids,
            alice,
            DisplayName::parse("Acme").unwrap(),
        )
        .await
        .unwrap();

        // 1. Personal vault (not travel-safe) + item
        let vault_id = create_personal_vault(&store, &clock, &ids, alice, vec![1, 2], 1, false)
            .await
            .unwrap();
        let item_id = create_item(
            &store,
            &FakeEnvelopeValidator,
            &clock,
            &ids,
            alice,
            ItemScope::Personal(vault_id),
            vec![10, 20, 30],
            vec![40, 50],
            1,
        )
        .await
        .unwrap();

        // Cross-account update returns NotFound
        assert_eq!(
            update_item(
                &store,
                &FakeEnvelopeValidator,
                &clock,
                bob,
                item_id,
                1,
                vec![11],
                vec![41],
                1,
            )
            .await
            .unwrap_err(),
            ApplicationError::NotFound
        );

        // Attachment chunking
        let att_id = start_attachment_upload(&store, &clock, &ids, alice, item_id, 10, 2)
            .await
            .unwrap();
        assert!(
            !upload_attachment_chunk(&store, &blobs, alice, att_id, 0, false, b"hello")
                .await
                .unwrap()
        );
        assert!(
            upload_attachment_chunk(&store, &blobs, alice, att_id, 1, true, b"world")
                .await
                .unwrap()
        );

        // 2. Travel Mode withholds non-travel-safe personal vault
        set_travel_mode(&store, &clock, alice, true, true)
            .await
            .unwrap();
        let snap = sync_vault(&store, &org_store, alice).await.unwrap();
        assert!(snap.items.is_empty());

        // 3. Travel-safe collection + key grant + rekey write-freeze
        let col_id = create_collection(
            &store,
            &org_store,
            &clock,
            &ids,
            alice,
            org_id,
            vec![9, 9],
            true,
        )
        .await
        .unwrap();
        upload_key_grant(
            &store,
            &org_store,
            &FakeGrantVerifier,
            &clock,
            &ids,
            alice,
            &[1u8; 32],
            org_id,
            col_id,
            alice,
            1,
            vec![7, 7],
            [0u8; 64],
        )
        .await
        .unwrap();
        set_collection_access(&store, &org_store, &clock, &ids, alice, col_id, alice, true)
            .await
            .unwrap();

        start_rekey(&store, &org_store, &clock, &ids, alice, col_id, true)
            .await
            .unwrap();
        // Old key version 1 rejected during WriteFreeze
        assert_eq!(
            create_item(
                &store,
                &FakeEnvelopeValidator,
                &clock,
                &ids,
                alice,
                ItemScope::Collection(col_id),
                vec![1, 2],
                vec![3, 4],
                1,
            )
            .await
            .unwrap_err(),
            ApplicationError::Conflict
        );

        // Upload v2 grant and complete rekey
        upload_key_grant(
            &store,
            &org_store,
            &FakeGrantVerifier,
            &clock,
            &ids,
            alice,
            &[1u8; 32],
            org_id,
            col_id,
            alice,
            2,
            vec![8, 8],
            [0u8; 64],
        )
        .await
        .unwrap();
        let next_ver = complete_rekey(&store, &org_store, &clock, &ids, alice, col_id)
            .await
            .unwrap();
        assert_eq!(next_ver, 2);
    });
}

// --- Phase 6 Infrastructure Secrets tests ---

#[test]
fn secrets_versions_rollback_machine_grant_and_rotation() {
    pollster::block_on(async {
        let id_store = MemoryIdentityStore::new();
        let org_store = MemoryOrgStore::new();
        let sec_store = MemorySecretsStore::new();
        let clock = FixedClock(Timestamp::from_secs(4_000));
        let ids = SeqIds::new();
        let entropy = FakeEntropy::new();
        let hasher = FakeHasher;
        let owner = account_id();

        let org_id = create_organization(
            &org_store,
            &clock,
            &ids,
            owner,
            DisplayName::parse("Acme").unwrap(),
        )
        .await
        .unwrap();
        let proj_id = create_project(
            &sec_store,
            &org_store,
            &clock,
            &ids,
            owner,
            org_id,
            DisplayName::parse("api").unwrap(),
        )
        .await
        .unwrap();
        let env_id = create_environment(
            &sec_store,
            &org_store,
            &clock,
            &ids,
            owner,
            proj_id,
            DisplayName::parse("prod").unwrap(),
        )
        .await
        .unwrap();

        let (sec_id, v1) = publish_secret_version(
            &sec_store,
            &org_store,
            &FakeEnvelopeValidator,
            &clock,
            &ids,
            owner,
            env_id,
            DisplayName::parse("DB_PASS").unwrap(),
            vec![1, 1],
            vec![2, 2],
        )
        .await
        .unwrap();
        assert_eq!(v1, 1);

        let (_sid, v2) = publish_secret_version(
            &sec_store,
            &org_store,
            &FakeEnvelopeValidator,
            &clock,
            &ids,
            owner,
            env_id,
            DisplayName::parse("DB_PASS").unwrap(),
            vec![3, 3],
            vec![4, 4],
        )
        .await
        .unwrap();
        assert_eq!(v2, 2);

        rollback_secret(&sec_store, &org_store, &clock, &ids, owner, sec_id, 1)
            .await
            .unwrap();

        let machine_id = create_machine_identity(
            &id_store,
            &org_store,
            &clock,
            &ids,
            owner,
            org_id,
            DisplayName::parse("ci").unwrap(),
            vec![TokenScope::ReadSecrets],
            [1; 32],
            [2; 32],
        )
        .await
        .unwrap();
        issue_machine_token(
            &id_store,
            &org_store,
            &clock,
            &entropy,
            &hasher,
            owner,
            machine_id,
            Seconds::from_secs(3600),
        )
        .await
        .unwrap();

        grant_machine_environment(
            &sec_store,
            &id_store,
            &org_store,
            &FakeGrantVerifier,
            &clock,
            &ids,
            owner,
            &[1u8; 32],
            machine_id,
            env_id,
            vec![9, 9],
            [0u8; 64],
            Seconds::from_secs(3600),
        )
        .await
        .unwrap();

        let got =
            read_environment_secrets_for_machine(&sec_store, &id_store, &clock, machine_id, env_id)
                .await
                .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.version(), 1);

        set_rotation_schedule(
            &sec_store,
            &org_store,
            &clock,
            &ids,
            owner,
            sec_id,
            Seconds::from_secs(86_400),
        )
        .await
        .unwrap();
    });
}
