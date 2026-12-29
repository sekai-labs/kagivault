use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, ORIGIN};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use kagivault_adapters_http::{AppState, router};
use kagivault_application::identity::{
    login_finish, login_start, register_finish, register_start, verify_email,
};
use kagivault_application::ports::{
    Clock, CollectionRekeyHook, CryptoPortError, Entropy, EntropyError, FactorCipherPort,
    IdGenerator, MailerError, MailerPort, OpaqueLoginStart, OpaqueServerPort, RateLimiterPort,
    StoreError, TokenHasher,
};
use kagivault_application::testing::{MemoryIdentityStore, MemoryOrgStore};
use kagivault_domain::{
    Device, DeviceId, DeviceKind, DeviceName, DisplayName, Email, OrganizationId, Seconds,
    SecretDigest, SessionPolicy, Timestamp,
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
        Self(AtomicU64::new(100))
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
struct AllowRekeyHook;
#[async_trait]
impl CollectionRekeyHook for AllowRekeyHook {
    async fn remaining_grant_holders(
        &self,
        _: OrganizationId,
        _: kagivault_domain::AccountId,
    ) -> Result<usize, StoreError> {
        Ok(1)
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
) -> (kagivault_domain::AccountId, String) {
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

#[tokio::test]
async fn org_http_endpoints_and_askama_page_work_with_tenant_isolation() {
    let id_store = Arc::new(MemoryIdentityStore::new());
    let org_store = Arc::new(MemoryOrgStore::new());
    let clock = FixedClock(Timestamp::from_secs(2_000));
    let ids = SeqIds::new();
    let entropy = SeqEntropy::new();
    let hasher = TestHasher;
    let opaque = TestOpaque;

    let (_owner_id, owner_auth) = seed_user(
        &id_store,
        &clock,
        &ids,
        &entropy,
        &hasher,
        &opaque,
        "owner@example.com",
    )
    .await;
    let (member_id, member_auth) = seed_user(
        &id_store,
        &clock,
        &ids,
        &entropy,
        &hasher,
        &opaque,
        "member@example.com",
    )
    .await;
    let (_outsider_id, outsider_auth) = seed_user(
        &id_store,
        &clock,
        &ids,
        &entropy,
        &hasher,
        &opaque,
        "outsider@example.com",
    )
    .await;

    let state = AppState::new(
        id_store,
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
    .with_organization(org_store, Arc::new(AllowRekeyHook));

    let app = router(state);

    // 1. Create org
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/orgs")
                .header(ORIGIN, "https://vault.example.com")
                .header(AUTHORIZATION, &owner_auth)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Acme Corp" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let org_json: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let org_id = org_json["id"].as_str().unwrap();

    // 2. Invite member & accept
    let inv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/orgs/{org_id}/invitations"))
                .header(ORIGIN, "https://vault.example.com")
                .header(AUTHORIZATION, &owner_auth)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": "member@example.com", "role": "member" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);
    let inv_json: Value =
        serde_json::from_slice(&inv_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let inv_tok = inv_json["invitationToken"].as_str().unwrap();

    let acc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/orgs/invitations/accept")
                .header(ORIGIN, "https://vault.example.com")
                .header(AUTHORIZATION, &member_auth)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": "member@example.com", "invitationToken": inv_tok })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acc_resp.status(), StatusCode::NO_CONTENT);

    // 3. Member gets 403 on policy, outsider gets 404 on audit
    let pol_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/orgs/{org_id}/policies"))
                .header(ORIGIN, "https://vault.example.com")
                .header(AUTHORIZATION, &member_auth)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "kind": "require_two_factor", "enabled": true, "configJson": "{}" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pol_resp.status(), StatusCode::FORBIDDEN);

    let out_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/orgs/{org_id}/audit"))
                .header(AUTHORIZATION, &outsider_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(out_resp.status(), StatusCode::NOT_FOUND);

    // 4. Offboard member & verify Askama /app/orgs/{org_id}
    let off_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/orgs/{org_id}/offboard"))
                .header(ORIGIN, "https://vault.example.com")
                .header(AUTHORIZATION, &owner_auth)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "accountId": member_id.as_uuid(), "email": "member@example.com" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(off_resp.status(), StatusCode::NO_CONTENT);

    let page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/app/orgs/{org_id}"))
                .header(AUTHORIZATION, &owner_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        page_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Acme Corp"));
}
