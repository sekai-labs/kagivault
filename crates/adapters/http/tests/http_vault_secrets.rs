use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, ORIGIN};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use kagivault_adapters_http::{AppState, router};
use kagivault_application::identity::{
    login_finish, login_start, register_finish, register_start, verify_email,
};
use kagivault_application::ports::{
    BlobStorePort, Clock, CollectionRekeyHook, CryptoPortError, Entropy, EntropyError,
    EnvelopeValidatorPort, FactorCipherPort, GrantVerifierPort, IdGenerator,
    IdentityUnitOfWorkFactory, MailerError, MailerPort, OpaqueLoginStart, OpaqueServerPort,
    RateLimiterPort, SecretsUnitOfWorkFactory, StoreError, TokenHasher,
};
use kagivault_application::testing::{
    MemoryIdentityStore, MemoryOrgStore, MemorySecretsStore, MemoryVaultStore,
};
use kagivault_domain::{
    AccountId, Device, DeviceId, DeviceKind, DeviceName, DisplayName, Email, EnvironmentId,
    IdentityGrant, IdentityGrantId, MachineIdentity, MachineIdentityId, OpaqueRecord,
    OrganizationId, Seconds, SecretDigest, SessionPolicy, Timestamp, TokenScope,
};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

struct FixedClock(Timestamp);
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

struct SeqIds(AtomicU64);
impl SeqIds {
    fn new() -> Self {
        Self(AtomicU64::new(500))
    }
}
impl IdGenerator for SeqIds {
    fn next_uuid(&self) -> Uuid {
        Uuid::from_u128(u128::from(self.0.fetch_add(1, Ordering::Relaxed)))
    }
}

struct SeqEntropy(AtomicU8);
impl SeqEntropy {
    fn new() -> Self {
        Self(AtomicU8::new(1))
    }
}
impl Entropy for SeqEntropy {
    fn fill(&self, out: &mut [u8]) -> Result<(), EntropyError> {
        let s = self.0.fetch_add(1, Ordering::Relaxed);
        for (i, b) in out.iter_mut().enumerate() {
            *b = s.wrapping_add(i as u8);
        }
        Ok(())
    }
}

struct TestHasher;
impl TokenHasher for TestHasher {
    fn sha256(&self, input: &[u8]) -> SecretDigest {
        let mut out = [0u8; 32];
        for (i, &b) in input.iter().enumerate() {
            out[i % 32] ^= b.wrapping_add(i as u8);
        }
        SecretDigest::from_bytes(out)
    }
}

struct TestOpaque;
impl OpaqueServerPort for TestOpaque {
    fn registration_start(&self, _: &[u8], r: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(r.to_vec())
    }
    fn registration_finish(&self, u: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(u.to_vec())
    }
    fn login_start(
        &self,
        _: &[u8],
        _: Option<&[u8]>,
        r: &[u8],
    ) -> Result<OpaqueLoginStart, CryptoPortError> {
        Ok(OpaqueLoginStart {
            response: r.to_vec(),
            state: b"s".to_vec(),
        })
    }
    fn login_finish(&self, _: &[u8], _: &[u8]) -> Result<(), CryptoPortError> {
        Ok(())
    }
}

struct TestCipher;
impl FactorCipherPort for TestCipher {
    fn encrypt_factor(&self, _: u32, p: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(p.to_vec())
    }
    fn decrypt_factor(&self, _: u32, c: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(c.to_vec())
    }
}

struct SinkMailer;
#[async_trait]
impl MailerPort for SinkMailer {
    async fn send_verification(&self, _: &str, _: &str) -> Result<(), MailerError> {
        Ok(())
    }
    async fn send_invitation(&self, _: &str, _: &str) -> Result<(), MailerError> {
        Ok(())
    }
    async fn send_security_notice(&self, _: &str, _: &str) -> Result<(), MailerError> {
        Ok(())
    }
}

struct AllowRekeyHook;
#[async_trait]
impl CollectionRekeyHook for AllowRekeyHook {
    async fn remaining_grant_holders(
        &self,
        _: OrganizationId,
        _: AccountId,
    ) -> Result<usize, StoreError> {
        Ok(1)
    }
}

struct AllowLimiter;
#[async_trait]
impl RateLimiterPort for AllowLimiter {
    async fn check_and_record(
        &self,
        _: &str,
        _: u32,
        _: Seconds,
        _: Timestamp,
    ) -> Result<bool, StoreError> {
        Ok(true)
    }
}

struct AllowGrantVerifier;
impl GrantVerifierPort for AllowGrantVerifier {
    fn verify_key_grant(
        &self,
        _: &[u8; 32],
        _: &[u8; 16],
        _: &[u8],
        _: &[u8; 64],
    ) -> Result<(), CryptoPortError> {
        Ok(())
    }
}

struct Kgv1Validator;
impl EnvelopeValidatorPort for Kgv1Validator {
    fn validate_envelope(&self, envelope: &[u8], max_bytes: usize) -> Result<(), CryptoPortError> {
        if envelope.len() <= max_bytes && envelope.starts_with(b"KGV1") {
            Ok(())
        } else {
            Err(CryptoPortError::InvalidInput)
        }
    }
}

struct MemoryBlobStore;
#[async_trait]
impl BlobStorePort for MemoryBlobStore {
    async fn put_chunk(&self, _: &str, _: u64, _: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }
    async fn get_blob(&self, _: &str) -> Result<Vec<u8>, StoreError> {
        Ok(vec![])
    }
    async fn delete_blob(&self, _: &str) -> Result<(), StoreError> {
        Ok(())
    }
}

async fn seed_user(
    store: &MemoryIdentityStore,
    clock: &FixedClock,
    ids: &SeqIds,
    entropy: &SeqEntropy,
    hasher: &TestHasher,
    opaque: &TestOpaque,
    email_str: &str,
) -> (AccountId, String) {
    let email = Email::parse(email_str).unwrap();
    let start = register_start(
        store, clock, ids, hasher, opaque, &email, false, None, b"req",
    )
    .await
    .unwrap();
    let aid = register_finish(
        store,
        clock,
        ids,
        hasher,
        opaque,
        &SinkMailer,
        start.account_id,
        email,
        DisplayName::parse("User").unwrap(),
        false,
        None,
        b"up",
    )
    .await
    .unwrap();
    verify_email(store, clock, aid).await.unwrap();
    let ls = login_start(store, clock, &AllowLimiter, opaque, email_str, "k", b"ke1")
        .await
        .unwrap();
    let device = Device::register(
        DeviceId::from_uuid(ids.next_uuid()),
        aid,
        DeviceName::parse("CLI").unwrap(),
        DeviceKind::Cli,
        clock.0,
    );
    let issued = login_finish(
        store,
        clock,
        ids,
        entropy,
        hasher,
        opaque,
        device,
        SessionPolicy::new(Seconds::from_secs(300), Seconds::from_secs(3600)).unwrap(),
        &ls.opaque_state,
        b"ke3",
    )
    .await
    .unwrap();
    (aid, format!("Bearer {}", STANDARD.encode(issued.raw_token)))
}

async fn json_req(
    app: &axum::Router,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header(ORIGIN, "https://vault.example.com");
    if let Some(t) = auth_header {
        b = b.header(AUTHORIZATION, t);
    }
    let req = if let Some(val) = body {
        b.header("content-type", "application/json")
            .body(Body::from(val.to_string()))
            .unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn vault_and_secrets_http_flows_enforce_isolation_and_machine_auth() {
    let id_store = Arc::new(MemoryIdentityStore::new());
    let org_store = Arc::new(MemoryOrgStore::new());
    let vault_store = Arc::new(MemoryVaultStore::new());
    let sec_store = Arc::new(MemorySecretsStore::new());
    let clock = FixedClock(Timestamp::from_secs(10_000));
    let ids = SeqIds::new();
    let entropy = SeqEntropy::new();
    let hasher = TestHasher;
    let opaque = TestOpaque;

    let (acct1, tok1) = seed_user(
        &id_store,
        &clock,
        &ids,
        &entropy,
        &hasher,
        &opaque,
        "alice@example.com",
    )
    .await;
    let (_acct2, tok2) = seed_user(
        &id_store,
        &clock,
        &ids,
        &entropy,
        &hasher,
        &opaque,
        "bob@example.com",
    )
    .await;

    let org_id = kagivault_application::organization::create_organization(
        &*org_store,
        &clock,
        &ids,
        acct1,
        DisplayName::parse("Acme").unwrap(),
    )
    .await
    .unwrap();
    let machine_id = MachineIdentityId::from_uuid(ids.next_uuid());
    let grant_id = IdentityGrantId::from_uuid(ids.next_uuid());

    let state = AppState::new(
        id_store.clone(),
        Arc::new(clock),
        Arc::new(entropy),
        Arc::new(ids),
        Arc::new(hasher),
        Arc::new(opaque),
        Arc::new(TestCipher),
        Arc::new(SinkMailer),
        Arc::new(AllowLimiter),
        "https://vault.example.com".to_owned(),
        false,
        false,
        SessionPolicy::new(Seconds::from_secs(300), Seconds::from_secs(3600)).unwrap(),
    )
    .with_organization(org_store.clone(), Arc::new(AllowRekeyHook))
    .with_vault(
        vault_store,
        Arc::new(AllowGrantVerifier),
        Arc::new(Kgv1Validator),
        Arc::new(MemoryBlobStore),
    )
    .with_secrets(sec_store.clone());

    let app = router(state);

    // 1. Personal vault + item + update + attachment + travel mode + sync.
    let (st, hdrs, body) = json_req(
        &app,
        "POST",
        "/api/v1/vaults",
        Some(&tok1),
        Some(json!({
            "wrappedVaultKey": STANDARD.encode(b"wrapped-key-1"),
            "keyVersion": 1,
            "travelSafe": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(CACHE_CONTROL).unwrap(), "no-store");
    let vault_id: Uuid = serde_json::from_slice(&body).unwrap();

    let (st, _, body) = json_req(
        &app,
        "POST",
        "/api/v1/items",
        Some(&tok1),
        Some(json!({
            "vaultId": vault_id,
            "envelope": STANDARD.encode(b"KGV1-item-1"),
            "wrappedItemKey": STANDARD.encode(b"wrapped-ik-1"),
            "keyVersion": 1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let item_id: Uuid = serde_json::from_slice(&body).unwrap();

    // Cross-account update returns 404.
    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/items/{item_id}"),
        Some(&tok2),
        Some(json!({
            "expectedRevision": 1,
            "envelope": STANDARD.encode(b"KGV1-hijack"),
            "wrappedItemKey": STANDARD.encode(b"wrapped-ik-2"),
            "keyVersion": 1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Owner update bumps revision to 2.
    let (st, _, body) = json_req(
        &app,
        "POST",
        &format!("/api/v1/items/{item_id}"),
        Some(&tok1),
        Some(json!({
            "expectedRevision": 1,
            "envelope": STANDARD.encode(b"KGV1-item-1-v2"),
            "wrappedItemKey": STANDARD.encode(b"wrapped-ik-1"),
            "keyVersion": 1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev: u64 = serde_json::from_slice(&body).unwrap();
    assert_eq!(rev, 2);

    // Attachment start + chunk upload.
    let (st, _, body) = json_req(
        &app,
        "POST",
        "/api/v1/attachments",
        Some(&tok1),
        Some(json!({
            "itemId": item_id,
            "totalBytes": 10,
            "chunkCount": 1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let att_id: Uuid = serde_json::from_slice(&body).unwrap();

    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/attachments/{att_id}/chunks"),
        Some(&tok1),
        Some(json!({
            "sequence": 0,
            "isFinal": true,
            "ciphertext": STANDARD.encode(b"0123456789")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Travel mode + sync.
    let (st, _, _) = json_req(
        &app,
        "POST",
        "/api/v1/travel-mode",
        Some(&tok1),
        Some(json!({ "enabled": true, "clientPurgeAcknowledged": true })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, body) = json_req(&app, "GET", "/api/v1/sync", Some(&tok1), None).await;
    assert_eq!(st, StatusCode::OK);
    let sync: Value = serde_json::from_slice(&body).unwrap();
    assert!(sync["items"].as_array().unwrap().is_empty());

    // 2. Secrets project -> environment -> publish v1 & v2 -> rollback -> rotation -> machine read.
    let (st, _, body) = json_req(
        &app,
        "POST",
        "/api/v1/secrets/projects",
        Some(&tok1),
        Some(json!({ "organizationId": org_id.as_uuid(), "name": "prod-api" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let proj_id: Uuid = serde_json::from_slice(&body).unwrap();

    let (st, _, body) = json_req(
        &app,
        "POST",
        &format!("/api/v1/secrets/projects/{proj_id}/environments"),
        Some(&tok1),
        Some(json!({ "name": "production" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let env_id: Uuid = serde_json::from_slice(&body).unwrap();

    let (st, _, body) = json_req(
        &app,
        "POST",
        &format!("/api/v1/secrets/environments/{env_id}/items"),
        Some(&tok1),
        Some(json!({
            "name": "DB_PASS",
            "envelope": STANDARD.encode(b"KGV1-secret-v1"),
            "wrappedVersionKey": STANDARD.encode(b"wrapped-svk-1")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pub1: Value = serde_json::from_slice(&body).unwrap();
    let secret_id = Uuid::parse_str(pub1["secretId"].as_str().unwrap()).unwrap();
    assert_eq!(pub1["version"], 1);

    let (st, _, body) = json_req(
        &app,
        "POST",
        &format!("/api/v1/secrets/environments/{env_id}/items"),
        Some(&tok1),
        Some(json!({
            "name": "DB_PASS",
            "envelope": STANDARD.encode(b"KGV1-secret-v2"),
            "wrappedVersionKey": STANDARD.encode(b"wrapped-svk-2")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pub2: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(pub2["version"], 2);

    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/secrets/items/{secret_id}/rollback"),
        Some(&tok1),
        Some(json!({ "targetVersion": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/secrets/items/{secret_id}/rotation"),
        Some(&tok1),
        Some(json!({ "intervalSeconds": 86_400 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Issue machine identity + grant for env_id.
    let machine_raw = b"machine-secret-token-32bytes-pad";
    let mut machine =
        MachineIdentity::register(machine_id, org_id, DisplayName::parse("ci-runner").unwrap());
    machine.set_scopes(vec![TokenScope::ReadSecrets]).unwrap();
    machine.set_public_keys([7; 32], [8; 32]).unwrap();
    machine
        .issue_token(TestHasher.sha256(machine_raw), Timestamp::from_secs(13_600))
        .unwrap();
    let mut id_uow = IdentityUnitOfWorkFactory::begin(&*id_store).await.unwrap();
    id_uow.put_machine_identity(&machine).await.unwrap();
    id_uow.commit().await.unwrap();

    let grant = IdentityGrant::restore(
        grant_id,
        machine_id,
        EnvironmentId::from_uuid(env_id),
        OpaqueRecord::new(b"grant-payload".to_vec()).unwrap(),
        [0x55; 64],
        acct1,
        Timestamp::from_secs(13_600),
        None,
        Timestamp::from_secs(10_000),
    );
    let mut sec_uow = SecretsUnitOfWorkFactory::begin(&*sec_store).await.unwrap();
    sec_uow.put_identity_grant(&grant).await.unwrap();
    sec_uow.commit().await.unwrap();

    let machine_auth = format!("Bearer {}", STANDARD.encode(machine_raw));
    let (st, _, body) = json_req(
        &app,
        "GET",
        &format!("/api/v1/secrets/environments/{env_id}/machine-read"),
        Some(&machine_auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["signerAccountId"], acct1.as_uuid().to_string());
    let secrets = response["secrets"].as_array().unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0]["name"], "DB_PASS");
    assert_eq!(secrets[0]["version"], 1);
    assert_eq!(secrets[0]["envelope"], STANDARD.encode(b"KGV1-secret-v1"));
    assert_eq!(response["payload"], STANDARD.encode(b"grant-payload"));
}
