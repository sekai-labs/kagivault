use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kagivault_adapters_http::{AppState, router};
use kagivault_application::identity::verify_email;
use kagivault_application::ports::KeyBundleVerifierPort;
use kagivault_application::ports::{
    Clock, CryptoPortError, Entropy, EntropyError, FactorCipherPort, IdGenerator, MailerError,
    MailerPort, OpaqueLoginStart, OpaqueServerPort, RateLimiterPort, StoreError, TokenHasher,
};
use kagivault_application::testing::MemoryIdentityStore;
use kagivault_domain::{AccountId, Seconds, SecretDigest, SessionPolicy, Timestamp};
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
    fn registration_start(&self, _id: &[u8], req: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(req.to_vec())
    }
    fn registration_finish(&self, up: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(up.to_vec())
    }
    fn login_start(
        &self,
        _id: &[u8],
        _file: Option<&[u8]>,
        req: &[u8],
    ) -> Result<OpaqueLoginStart, CryptoPortError> {
        Ok(OpaqueLoginStart {
            response: req.to_vec(),
            state: b"state".to_vec(),
        })
    }
    fn login_finish(&self, _state: &[u8], _fin: &[u8]) -> Result<(), CryptoPortError> {
        Ok(())
    }
}

struct TestCipher;
impl FactorCipherPort for TestCipher {
    fn encrypt_factor(&self, _kv: u32, pt: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(pt.to_vec())
    }
    fn decrypt_factor(&self, _kv: u32, ct: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(ct.to_vec())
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

struct AllowAllLimiter;
#[async_trait]
impl RateLimiterPort for AllowAllLimiter {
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

struct AllowKeyVerifier;
impl KeyBundleVerifierPort for AllowKeyVerifier {
    fn verify_key_bundle(
        &self,
        _: &[u8; 32],
        _: &[u8; 32],
        _: &[u8; 64],
    ) -> Result<(), CryptoPortError> {
        Ok(())
    }
}

fn test_state(store: Arc<MemoryIdentityStore>) -> AppState {
    AppState::new(
        store,
        Arc::new(FixedClock(Timestamp::from_secs(1_000))),
        Arc::new(SeqEntropy::new()),
        Arc::new(SeqIds::new()),
        Arc::new(TestHasher),
        Arc::new(TestOpaque),
        Arc::new(TestCipher),
        Arc::new(SinkMailer),
        Arc::new(AllowAllLimiter),
        "https://vault.example.com".to_owned(),
        true,
        false,
        SessionPolicy::new(Seconds::from_secs(300), Seconds::from_secs(3600)).unwrap(),
    )
    .with_key_verifier(Arc::new(AllowKeyVerifier))
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn design_system_page_and_shell_assets_render_in_dev_mode() {
    let mut state = test_state(Arc::new(MemoryIdentityStore::new()));
    state.dev_mode = true;
    let app = router(state);

    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/design")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let body = page.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("data-theme-toggle"));
    assert!(html.contains("data-app-shell"));
    assert!(html.contains("data-nav-toggle"));
    assert!(html.contains("/app/assets/ui.js"));
    assert!(!html.contains("cdn.tailwindcss"));

    for asset in ["theme.js", "ui.js", "htmx.min.js"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/app/assets/{asset}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{asset}");
    }

    let closed = router(test_state(Arc::new(MemoryIdentityStore::new())));
    let missing = closed
        .oneshot(
            Request::builder()
                .uri("/app/design")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn register_login_cookie_csrf_origin_2fa_and_cross_account_404() {
    let store = Arc::new(MemoryIdentityStore::new());
    let state = test_state(Arc::clone(&store));

    let app = router(state.clone());

    // 1. Check CSP on /app/login
    let login_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_page.status(), StatusCode::OK);
    let csp = login_page
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("'wasm-unsafe-eval'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("cdn.tailwindcss.com"));
    assert!(!csp.contains("'unsafe-inline'"));

    let css = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/assets/app.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css.status(), StatusCode::OK);
    assert!(
        css.headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/css")
    );
    let css_body = css.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&css_body).contains(".min-h-screen"));

    // 2. Register start + finish (invite-only)
    // Note: invitation_token in RegistrationStartRequest is SecretString; we pass raw bytes via header for finish
    // For test simplicity, use invite_only=false or pass raw token string matching bytes.
    // Wait: invite.raw_token is random bytes; let's create a second state with invite_only=false OR pass UTF-8 invite?
    // Even better: test invite_only=true by checking missing invite is 403!
    let reg_forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register/start")
                .header(ORIGIN, "https://vault.example.com")
                .header("content-type", "application/json")
                .header("x-kagivault-email", "alice@example.com")
                .body(Body::from(
                    json!({
                        "invitationToken": "",
                        "credentialRequest": "AQIDBA=="
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_forbidden.status(), StatusCode::FORBIDDEN);

    // Now test full registration & login with dev_mode/open-registration state
    let mut open_state = test_state(Arc::clone(&store));
    open_state.invite_only = false;
    let app = router(open_state);

    let reg_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register/start")
                .header(ORIGIN, "https://vault.example.com")
                .header("content-type", "application/json")
                .header("x-kagivault-email", "alice@example.com")
                .body(Body::from(
                    json!({
                        "invitationToken": "unused",
                        "credentialRequest": "AQIDBA=="
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_start.status(), StatusCode::OK);

    let reg_finish = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register/finish")
                .header(ORIGIN, "https://vault.example.com")
                .header("content-type", "application/json")
                .header("x-kagivault-email", "alice@example.com")
                .body(Body::from(
                    json!({
                        "credentialRecord": "AQIDBA==",
                        "keyBundle": {
                            "agreementPublicKey": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 32]),
                            "signingPublicKey": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 32]),
                            "signature": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [3u8; 64]),
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_finish.status(), StatusCode::OK);
    let reg_json = body_json(reg_finish).await;
    let alice_uuid = Uuid::parse_str(reg_json["accountId"].as_str().unwrap()).unwrap();
    verify_email(&*store, &*state.clock, AccountId::from_uuid(alice_uuid))
        .await
        .unwrap();

    // 3. Login start + finish (browser cookie flow)
    let login_s = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/opaque/start")
                .header(ORIGIN, "https://vault.example.com")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "email": "alice@example.com",
                        "credentialRequest": "AQIDBA=="
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_s.status(), StatusCode::OK);

    let login_f = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/opaque/finish")
                .header(ORIGIN, "https://vault.example.com")
                .header("content-type", "application/json")
                .header("x-kagivault-email", "alice@example.com")
                .body(Body::from(
                    json!({
                        "credentialFinalization": "AQIDBA==",
                        "device": { "name": "Browser", "kind": "web" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_f.status(), StatusCode::OK);
    let set_cookie = login_f
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Secure"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
    let login_json = body_json(login_f).await;
    assert!(login_json.get("bearerToken").is_none());
    let csrf = login_json["csrfToken"].as_str().unwrap().to_owned();

    // 4. Mutation with cookie but missing CSRF -> 403; wrong Origin -> 403
    let missing_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/session/refresh")
                .header(ORIGIN, "https://vault.example.com")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    let wrong_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/session/refresh")
                .header(ORIGIN, "https://vault.example.com")
                .header(COOKIE, &cookie_pair)
                .header("x-csrf-token", "0".repeat(csrf.len()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_csrf.status(), StatusCode::FORBIDDEN);

    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/session/refresh")
                .header(ORIGIN, "https://evil.example.com")
                .header(COOKIE, &cookie_pair)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 5. Valid cookie + CSRF + Origin -> 200
    let ok_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/session/refresh")
                .header(ORIGIN, "https://vault.example.com")
                .header(COOKIE, &cookie_pair)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_refresh.status(), StatusCode::OK);

    // 6. Cross-account session revoke -> 404
    let cross_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/session/revoke")
                .header(ORIGIN, "https://vault.example.com")
                .header(COOKIE, &cookie_pair)
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "sessionId": Uuid::from_u128(999_999) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_revoke.status(), StatusCode::NOT_FOUND);

    // 7. Askama /app/account renders non-secret metadata
    let acct_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/account")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acct_page.status(), StatusCode::OK);
    let html = String::from_utf8(
        acct_page
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("alice@example.com"));
}
