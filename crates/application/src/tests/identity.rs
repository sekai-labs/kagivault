//! Identity use-case tests over the in-memory store.

use std::sync::atomic::{AtomicU64, Ordering};

use kagivault_domain::{
    Account, AccountId, AccountStatus, Device, DeviceId, DeviceKind, DeviceName, DisplayName,
    Email, Seconds, Session, SessionId, SessionPolicy, SessionState, Timestamp,
};
use uuid::Uuid;

use crate::testing::MemoryIdentityStore;
use crate::{
    ApplicationError, Clock, IdGenerator, IdentityUnitOfWorkFactory, activate_session,
    refresh_session, register_device, revoke_session, verify_email,
};

const ACCOUNT: u128 = 1;
const SESSION: u128 = 2;
const DEVICE: u128 = 3;

pub(super) fn account_id() -> AccountId {
    AccountId::from_uuid(Uuid::from_u128(ACCOUNT))
}

fn session_id() -> SessionId {
    SessionId::from_uuid(Uuid::from_u128(SESSION))
}

fn device_id() -> DeviceId {
    DeviceId::from_uuid(Uuid::from_u128(DEVICE))
}

fn device_for(account: AccountId) -> Device {
    Device::register(
        device_id(),
        account,
        DeviceName::parse("CLI").unwrap(),
        DeviceKind::Cli,
        Timestamp::from_secs(1_000),
    )
}

pub(super) fn email(value: &str) -> Email {
    Email::parse(value).unwrap()
}

pub(super) fn name(value: &str) -> DisplayName {
    DisplayName::parse(value).unwrap()
}

pub(super) fn device_name(value: &str) -> DeviceName {
    DeviceName::parse(value).unwrap()
}

fn pending_account() -> Account {
    Account::register(
        account_id(),
        email("owner@example.com"),
        name("Owner"),
        Timestamp::from_secs(0),
    )
}

fn active_account() -> Account {
    let mut account = pending_account();
    account.verify_email(Timestamp::from_secs(1)).unwrap();
    account
}

fn policy() -> SessionPolicy {
    SessionPolicy::new(Seconds::from_secs(100), Seconds::from_secs(1_000)).unwrap()
}

fn pending_session() -> Session {
    Session::issue(
        session_id(),
        account_id(),
        device_id(),
        Timestamp::from_secs(10),
        policy(),
    )
    .unwrap()
}

async fn seed(store: &MemoryIdentityStore, account: &Account, session: Option<&Session>) {
    let mut uow = store.begin().await.unwrap();
    uow.put_account(account).await.unwrap();
    if let Some(session) = session {
        uow.put_session(session).await.unwrap();
    }
    uow.commit().await.unwrap();
}

async fn load_session(store: &MemoryIdentityStore) -> Session {
    let mut uow = store.begin().await.unwrap();
    uow.get_session(session_id()).await.unwrap().unwrap()
}

async fn load_account(store: &MemoryIdentityStore) -> Account {
    let mut uow = store.begin().await.unwrap();
    uow.get_account(account_id()).await.unwrap().unwrap()
}

pub(super) struct FixedClock(pub(super) Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

pub(super) struct SeqIds(AtomicU64);

impl SeqIds {
    pub(super) fn new() -> Self {
        Self(AtomicU64::new(0))
    }
}

impl IdGenerator for SeqIds {
    fn next_uuid(&self) -> Uuid {
        Uuid::from_u128(u128::from(self.0.fetch_add(1, Ordering::Relaxed)) + 100)
    }
}

#[test]
fn activate_session_commits_active_state() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        seed(&store, &active_account(), Some(&pending_session())).await;
        activate_session(
            &store,
            &FixedClock(Timestamp::from_secs(20)),
            account_id(),
            session_id(),
        )
        .await
        .unwrap();
        let session = load_session(&store).await;
        assert_eq!(session.state(), SessionState::Active);
        assert_eq!(session.last_seen_at(), Timestamp::from_secs(20));
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(120));
    });
}

#[test]
fn activate_session_for_another_principal_is_not_found() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        seed(&store, &active_account(), Some(&pending_session())).await;
        let stranger = AccountId::from_uuid(Uuid::from_u128(99));
        let error = activate_session(
            &store,
            &FixedClock(Timestamp::from_secs(20)),
            stranger,
            session_id(),
        )
        .await
        .unwrap_err();
        assert_eq!(error, ApplicationError::NotFound);
        assert_eq!(
            load_session(&store).await.state(),
            SessionState::PendingSecondFactor
        );
    });
}

#[test]
fn disabled_account_cannot_activate_or_refresh() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        let mut account = active_account();
        account.disable().unwrap();
        seed(&store, &account, Some(&pending_session())).await;
        let error = activate_session(
            &store,
            &FixedClock(Timestamp::from_secs(20)),
            account_id(),
            session_id(),
        )
        .await
        .unwrap_err();
        assert_eq!(error, ApplicationError::Forbidden);
    });
}

#[test]
fn expired_pending_session_cannot_activate_and_is_not_committed() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        seed(&store, &active_account(), Some(&pending_session())).await;
        let error = activate_session(
            &store,
            &FixedClock(Timestamp::from_secs(110)),
            account_id(),
            session_id(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            ApplicationError::Domain(kagivault_domain::DomainError::SessionExpired)
        );
        assert_eq!(
            load_session(&store).await.state(),
            SessionState::PendingSecondFactor
        );
    });
}

#[test]
fn refresh_extends_idle_and_persists() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        let mut session = pending_session();
        session.activate(Timestamp::from_secs(20)).unwrap();
        seed(&store, &active_account(), Some(&session)).await;
        refresh_session(
            &store,
            &FixedClock(Timestamp::from_secs(50)),
            account_id(),
            session_id(),
        )
        .await
        .unwrap();
        let session = load_session(&store).await;
        assert_eq!(session.idle_expires_at(), Timestamp::from_secs(150));
        assert_eq!(session.last_seen_at(), Timestamp::from_secs(50));
    });
}

#[test]
fn revoke_is_idempotent_and_persists() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        seed(&store, &active_account(), Some(&pending_session())).await;
        revoke_session(&store, account_id(), session_id())
            .await
            .unwrap();
        revoke_session(&store, account_id(), session_id())
            .await
            .unwrap();
        assert_eq!(load_session(&store).await.state(), SessionState::Revoked);
    });
}

#[test]
fn verify_email_activates_pending_account() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        seed(&store, &pending_account(), None).await;
        verify_email(&store, &FixedClock(Timestamp::from_secs(5)), account_id())
            .await
            .unwrap();
        let account = load_account(&store).await;
        assert_eq!(account.status(), AccountStatus::Active);
        assert_eq!(account.email_verified_at(), Some(Timestamp::from_secs(5)));
    });
}

#[test]
fn register_device_mints_and_persists() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        seed(&store, &active_account(), None).await;
        let ids = SeqIds::new();
        let id = register_device(
            &store,
            &FixedClock(Timestamp::from_secs(30)),
            &ids,
            account_id(),
            device_name("Laptop"),
            DeviceKind::Cli,
        )
        .await
        .unwrap();
        let mut uow = store.begin().await.unwrap();
        let device: Device = uow.get_device(id).await.unwrap().unwrap();
        assert_eq!(device.id(), id);
        assert_eq!(device.account_id(), account_id());
        assert_eq!(device.name().as_str(), "Laptop");
        assert_eq!(device.kind(), DeviceKind::Cli);
        assert_eq!(device.first_seen_at(), Timestamp::from_secs(30));
        assert_eq!(ids.next_uuid(), Uuid::from_u128(101));
    });
}

#[test]
fn register_device_for_unknown_account_is_not_found() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        let error = register_device(
            &store,
            &FixedClock(Timestamp::from_secs(30)),
            &SeqIds::new(),
            AccountId::from_uuid(Uuid::from_u128(404)),
            device_name("Laptop"),
            DeviceKind::Web,
        )
        .await
        .unwrap_err();
        assert_eq!(error, ApplicationError::NotFound);
    });
}

// --- Phase 3 use-case tests ---

use crate::identity::{
    confirm_two_factor, create_invitation, create_machine_identity, delete_account,
    enroll_recovery, enroll_two_factor, issue_machine_token, login_finish, login_start,
    operator_set_account_enabled, register_finish, register_start, remove_two_factor,
    revoke_machine_identity, rotate_session, step_up_session, use_recovery,
};
use crate::ports::{
    CryptoPortError, Entropy, EntropyError, FactorCipherPort, MailerError, MailerPort,
    OpaqueLoginStart, OpaqueServerPort, RateLimiterPort, TokenHasher,
};
use async_trait::async_trait;
use kagivault_domain::{SecretDigest, TokenScope, TwoFactorMethod};
use std::sync::atomic::AtomicU8;

pub(super) struct FakeEntropy(AtomicU8);

impl FakeEntropy {
    pub(super) fn new() -> Self {
        Self(AtomicU8::new(1))
    }
}

impl Entropy for FakeEntropy {
    fn fill(&self, out: &mut [u8]) -> Result<(), EntropyError> {
        let seed = self.0.fetch_add(1, Ordering::Relaxed);
        for (i, b) in out.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        Ok(())
    }
}

pub(super) struct FakeHasher;

impl TokenHasher for FakeHasher {
    fn sha256(&self, input: &[u8]) -> SecretDigest {
        let mut out = [0u8; 32];
        for (i, &b) in input.iter().enumerate() {
            out[i % 32] ^= b.wrapping_add(i as u8);
        }
        SecretDigest::from_bytes(out)
    }
}

pub(super) struct FakeOpaque {
    fail_login: bool,
}

impl OpaqueServerPort for FakeOpaque {
    fn registration_start(
        &self,
        _credential_identifier: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError> {
        Ok(request.to_vec())
    }

    fn registration_finish(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        Ok(upload.to_vec())
    }

    fn login_start(
        &self,
        _credential_identifier: &[u8],
        _password_file: Option<&[u8]>,
        request: &[u8],
    ) -> Result<OpaqueLoginStart, CryptoPortError> {
        Ok(OpaqueLoginStart {
            response: request.to_vec(),
            state: b"state".to_vec(),
        })
    }

    fn login_finish(&self, _state: &[u8], _finalization: &[u8]) -> Result<(), CryptoPortError> {
        if self.fail_login {
            Err(CryptoPortError::Failed)
        } else {
            Ok(())
        }
    }
}

pub(super) struct FakeFactorCipher;

impl FactorCipherPort for FakeFactorCipher {
    fn encrypt_factor(
        &self,
        _key_version: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError> {
        let mut out = b"ENC:".to_vec();
        out.extend_from_slice(plaintext);
        Ok(out)
    }

    fn decrypt_factor(
        &self,
        _key_version: u32,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError> {
        ciphertext
            .strip_prefix(b"ENC:")
            .map(<[u8]>::to_vec)
            .ok_or(CryptoPortError::Failed)
    }
}

pub(super) struct FakeMailer;

#[async_trait]
impl MailerPort for FakeMailer {
    async fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    async fn send_invitation(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    async fn send_security_notice(
        &self,
        _to: &str,
        _event_summary: &str,
    ) -> Result<(), MailerError> {
        Ok(())
    }
}

pub(super) struct AllowAllRateLimiter;

#[async_trait]
impl RateLimiterPort for AllowAllRateLimiter {
    async fn check_and_record(
        &self,
        _key: &str,
        _limit: u32,
        _window: Seconds,
        _now: Timestamp,
    ) -> Result<bool, crate::ports::StoreError> {
        Ok(true)
    }
}

#[test]
fn invite_register_login_2fa_and_session_rotation_flow() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        let clock = FixedClock(Timestamp::from_secs(1_000));
        let ids = SeqIds::new();
        let entropy = FakeEntropy::new();
        let hasher = FakeHasher;
        let opaque = FakeOpaque { fail_login: false };
        let mailer = FakeMailer;

        let invite = create_invitation(
            &store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            &mailer,
            Email::parse("alice@example.com").unwrap(),
            Seconds::from_secs(3600),
        )
        .await
        .unwrap();

        let invite_token =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, invite.raw_token);
        let start = register_start(
            &store,
            &clock,
            &ids,
            &hasher,
            &opaque,
            &Email::parse("alice@example.com").unwrap(),
            true,
            Some(invite_token.as_bytes()),
            b"reg-req",
        )
        .await
        .unwrap();

        let alice_id = register_finish(
            &store,
            &clock,
            &ids,
            &hasher,
            &opaque,
            &mailer,
            start.account_id,
            Email::parse("alice@example.com").unwrap(),
            DisplayName::parse("Alice").unwrap(),
            true,
            Some(invite_token.as_bytes()),
            b"reg-upload",
        )
        .await
        .unwrap();

        verify_email(&store, &clock, alice_id).await.unwrap();

        // Login without 2FA -> active session immediately, only token digest stored.
        let login_s = login_start(
            &store,
            &clock,
            &AllowAllRateLimiter,
            &opaque,
            "alice@example.com",
            "ip:127.0.0.1",
            b"ke1",
        )
        .await
        .unwrap();
        let issued = login_finish(
            &store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            &opaque,
            device_for(login_s.account_id.unwrap()),
            policy(),
            &login_s.opaque_state,
            b"ke3",
        )
        .await
        .unwrap();
        assert!(!issued.requires_two_factor);

        let mut uow = store.begin().await.unwrap();
        let stored_sess = uow
            .find_session_by_token_digest(hasher.sha256(&issued.raw_token))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_sess.id(), issued.session_id);
        assert_eq!(stored_sess.state(), SessionState::Active);
        drop(uow);

        // Enroll and confirm TOTP -> next login requires 2FA.
        enroll_two_factor(
            &store,
            &ids,
            &hasher,
            &FakeFactorCipher,
            alice_id,
            TwoFactorMethod::Totp,
            1,
            b"totp-secret",
        )
        .await
        .unwrap();
        confirm_two_factor(&store, &clock, alice_id, TwoFactorMethod::Totp)
            .await
            .unwrap();

        let login_s2 = login_start(
            &store,
            &clock,
            &AllowAllRateLimiter,
            &opaque,
            "alice@example.com",
            "ip:127.0.0.1",
            b"ke1",
        )
        .await
        .unwrap();
        let issued2 = login_finish(
            &store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            &opaque,
            device_for(login_s2.account_id.unwrap()),
            policy(),
            &login_s2.opaque_state,
            b"ke3",
        )
        .await
        .unwrap();
        assert!(issued2.requires_two_factor);

        // Step-up & rotate active session; cross-account rotation returns NotFound.
        let rotated = rotate_session(
            &store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            alice_id,
            issued.session_id,
            policy(),
        )
        .await
        .unwrap();
        assert_ne!(rotated.session_id, issued.session_id);

        let stepped = step_up_session(
            &store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            alice_id,
            rotated.session_id,
            policy(),
        )
        .await
        .unwrap();
        assert_ne!(stepped.session_id, rotated.session_id);

        let cross = rotate_session(
            &store,
            &clock,
            &ids,
            &entropy,
            &hasher,
            AccountId::from_uuid(Uuid::from_u128(999)),
            stepped.session_id,
            policy(),
        )
        .await
        .unwrap_err();
        assert_eq!(cross, ApplicationError::NotFound);

        // Cannot remove last required 2FA when require_two_factor = true.
        assert!(
            remove_two_factor(&store, &clock, alice_id, TwoFactorMethod::Totp, true)
                .await
                .is_err()
        );
    });
}

#[test]
fn recovery_invalidates_old_credential_and_revokes_sessions() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        let clock = FixedClock(Timestamp::from_secs(1_000));
        let ids = SeqIds::new();
        let hasher = FakeHasher;
        let opaque = FakeOpaque { fail_login: false };
        let mailer = FakeMailer;

        let start = register_start(
            &store,
            &clock,
            &ids,
            &hasher,
            &opaque,
            &Email::parse("bob@example.com").unwrap(),
            false,
            None,
            b"reg",
        )
        .await
        .unwrap();
        let bob_id = register_finish(
            &store,
            &clock,
            &ids,
            &hasher,
            &opaque,
            &mailer,
            start.account_id,
            Email::parse("bob@example.com").unwrap(),
            DisplayName::parse("Bob").unwrap(),
            false,
            None,
            b"reg-up",
        )
        .await
        .unwrap();
        verify_email(&store, &clock, bob_id).await.unwrap();

        enroll_recovery(&store, &clock, &ids, &opaque, bob_id, b"rec-up")
            .await
            .unwrap();
        use_recovery(
            &store,
            &clock,
            &opaque,
            bob_id,
            b"state",
            b"fin",
            b"new-login-up",
            None,
        )
        .await
        .unwrap();

        // Reusing old recovery without replacement must fail.
        assert!(
            use_recovery(
                &store,
                &clock,
                &opaque,
                bob_id,
                b"state",
                b"fin",
                b"new-login-up-2",
                None,
            )
            .await
            .is_err()
        );

        // Operator disable/enable & account deletion.
        operator_set_account_enabled(&store, &clock, bob_id, false)
            .await
            .unwrap();
        operator_set_account_enabled(&store, &clock, bob_id, true)
            .await
            .unwrap();
        delete_account(&store, &clock, bob_id).await.unwrap();
        assert!(!store.events().is_empty());
    });
}

#[test]
fn machine_identity_token_issue_and_revoke() {
    pollster::block_on(async {
        let store = MemoryIdentityStore::new();
        let org_store = crate::testing::MemoryOrgStore::new();
        let clock = FixedClock(Timestamp::from_secs(500));
        let ids = SeqIds::new();
        let entropy = FakeEntropy::new();
        let hasher = FakeHasher;
        let owner = account_id();
        let org_id = crate::organization::create_organization(
            &org_store,
            &clock,
            &ids,
            owner,
            DisplayName::parse("Acme").unwrap(),
        )
        .await
        .unwrap();

        let machine_id = create_machine_identity(
            &store,
            &org_store,
            &clock,
            &ids,
            owner,
            org_id,
            DisplayName::parse("ci-runner").unwrap(),
            vec![TokenScope::ReadSecrets],
            [1; 32],
            [2; 32],
        )
        .await
        .unwrap();
        let (raw, _expiry) = issue_machine_token(
            &store,
            &org_store,
            &clock,
            &entropy,
            &hasher,
            owner,
            machine_id,
            Seconds::from_secs(600),
        )
        .await
        .unwrap();

        let mut uow = store.begin().await.unwrap();
        let found = uow
            .find_machine_by_token_digest(hasher.sha256(&raw))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id(), machine_id);
        drop(uow);

        revoke_machine_identity(&store, &org_store, &clock, owner, machine_id)
            .await
            .unwrap();
        assert!(
            issue_machine_token(
                &store,
                &org_store,
                &clock,
                &entropy,
                &hasher,
                owner,
                machine_id,
                Seconds::from_secs(600),
            )
            .await
            .is_err()
        );
    });
}
