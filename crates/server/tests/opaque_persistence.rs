//! Verifies OPAQUE credentials survive a server restart with the persisted setup.

use async_trait::async_trait;
use kagivault_application::identity::{
    login_finish, login_start, register_finish, register_start, verify_email,
};
use kagivault_application::ports::{MailerError, MailerPort, RateLimiterPort, StoreError};
use kagivault_application::testing::MemoryIdentityStore;
use kagivault_crypto::opaque::{OpaqueClientLogin, OpaqueClientRegistration};
use kagivault_domain::{
    Device, DeviceId, DeviceKind, DeviceName, DisplayName, Email, Seconds, SessionPolicy,
};
use kagivault_server::opaque_setup::{init_opaque_setup, load_opaque_setup};
use kagivault_server::{OsEntropy, Sha256TokenHasher, SystemClock, UuidV7Generator};

const CREDENTIAL: &[u8] = b"argon2-derived-auth-credential";

struct NoopMailer;

#[async_trait]
impl MailerPort for NoopMailer {
    async fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    async fn send_invitation(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    async fn send_security_notice(&self, _to: &str, _summary: &str) -> Result<(), MailerError> {
        Ok(())
    }
}

struct AllowAllLimiter;

#[async_trait]
impl RateLimiterPort for AllowAllLimiter {
    async fn check_and_record(
        &self,
        _key: &str,
        _limit: u32,
        _window: Seconds,
        _now: kagivault_domain::Timestamp,
    ) -> Result<bool, StoreError> {
        Ok(true)
    }
}

#[tokio::test]
async fn register_restart_login_succeeds_with_persisted_setup() {
    let dir = tempfile::tempdir().unwrap();
    let setup_path = dir.path().join("opaque.setup");
    init_opaque_setup(&setup_path).unwrap();

    let store = MemoryIdentityStore::new();
    let clock = SystemClock;
    let ids = UuidV7Generator;
    let hasher = Sha256TokenHasher;
    let mailer = NoopMailer;
    let email = Email::parse("alice@example.com").unwrap();

    // First boot: register a real OPAQUE credential.
    let first_boot = load_opaque_setup(&setup_path).unwrap();
    let (registration, request) =
        OpaqueClientRegistration::start(&mut rand::rng(), CREDENTIAL).unwrap();
    let started = register_start(
        &store,
        &clock,
        &ids,
        &hasher,
        &first_boot,
        &email,
        false,
        None,
        &request,
    )
    .await
    .unwrap();
    let upload = registration
        .finish(&mut rand::rng(), CREDENTIAL, &started.opaque_response)
        .unwrap();
    let account_id = register_finish(
        &store,
        &clock,
        &ids,
        &hasher,
        &first_boot,
        &mailer,
        started.account_id,
        email.clone(),
        DisplayName::parse("Alice").unwrap(),
        false,
        None,
        &upload,
    )
    .await
    .unwrap();
    verify_email(&store, &clock, account_id).await.unwrap();
    drop(first_boot);

    // Restart: load the setup again from disk; login must still verify.
    let second_boot = load_opaque_setup(&setup_path).unwrap();
    let (login, request) = OpaqueClientLogin::start(&mut rand::rng(), CREDENTIAL).unwrap();
    let started = login_start(
        &store,
        &clock,
        &AllowAllLimiter,
        &second_boot,
        email.as_str(),
        "test-client",
        &request,
    )
    .await
    .unwrap();
    assert_eq!(started.account_id, Some(account_id));
    let (finalization, _session_key) = login
        .finish(&mut rand::rng(), CREDENTIAL, &started.opaque_response)
        .unwrap();
    let now = kagivault_application::ports::Clock::now(&clock);
    let device = Device::register(
        DeviceId::from_uuid(uuid::Uuid::now_v7()),
        account_id,
        DeviceName::parse("Test Browser").unwrap(),
        DeviceKind::Web,
        now,
    );
    let policy = SessionPolicy::new(Seconds::from_secs(300), Seconds::from_secs(3600)).unwrap();
    let issued = login_finish(
        &store,
        &clock,
        &ids,
        &OsEntropy,
        &hasher,
        &second_boot,
        device,
        policy,
        &started.opaque_state,
        &finalization,
    )
    .await
    .unwrap();
    assert!(!issued.requires_two_factor);
}
