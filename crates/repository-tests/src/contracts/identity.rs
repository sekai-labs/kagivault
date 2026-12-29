//! The Identity repository contract.

use core::fmt;

use async_trait::async_trait;
use kagivault_application::{IdentityUnitOfWorkFactory, StoreError};
use kagivault_domain::{
    Account, AccountId, AccountStatus, CredentialId, CredentialRecord, Device, DeviceId,
    DeviceKind, DeviceName, DisplayName, DomainError, DomainEvent, Email, EmergencyAccessGrant,
    EmergencyAccessId, Invitation, InvitationId, MachineIdentity, MachineIdentityId, OpaqueRecord,
    OrganizationId, RecoveryEnrollment, RecoveryId, Seconds, SecretDigest, Session, SessionId,
    SessionPolicy, SessionState, Timestamp, TokenScope, TwoFactorEnrollment, TwoFactorId,
    TwoFactorMethod,
};
use uuid::Uuid;

/// A persistence backend under contract.
#[async_trait]
pub trait IdentityBackend: IdentityUnitOfWorkFactory {
    /// Removes all state so the next case starts clean.
    async fn reset(&self) -> Result<(), StoreError>;
}

/// A contract failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractError {
    /// The store returned an unexpected error.
    Store(StoreError),
    /// A domain fixture was invalid.
    Domain(DomainError),
    /// A behavioral expectation failed.
    Assertion(&'static str),
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "store error: {error}"),
            Self::Domain(error) => write!(f, "domain error: {error}"),
            Self::Assertion(message) => write!(f, "contract assertion failed: {message}"),
        }
    }
}

impl core::error::Error for ContractError {}

impl From<StoreError> for ContractError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<DomainError> for ContractError {
    fn from(error: DomainError) -> Self {
        Self::Domain(error)
    }
}

fn ensure(condition: bool, message: &'static str) -> Result<(), ContractError> {
    if condition {
        Ok(())
    } else {
        Err(ContractError::Assertion(message))
    }
}

const T0: Timestamp = Timestamp::from_secs(1_000);

fn uuid(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

fn fixture_account(id: u128, email: &str) -> Result<Account, ContractError> {
    Ok(Account::register(
        AccountId::from_uuid(uuid(id)),
        Email::parse(email).map_err(|_| ContractError::Assertion("fixture email"))?,
        DisplayName::parse("Owner")
            .map_err(|_| ContractError::Assertion("fixture display name"))?,
        T0,
    ))
}

fn fixture_session(id: u128, account_id: AccountId) -> Result<Session, ContractError> {
    let policy = SessionPolicy::new(Seconds::from_secs(100), Seconds::from_secs(1_000))?;
    Ok(Session::issue(
        SessionId::from_uuid(uuid(id)),
        account_id,
        DeviceId::from_uuid(uuid(9_000 + id)),
        T0,
        policy,
    )?)
}

fn fixture_device(id: u128, account_id: AccountId) -> Result<Device, ContractError> {
    Ok(Device::register(
        DeviceId::from_uuid(uuid(id)),
        account_id,
        DeviceName::parse("Laptop").map_err(|_| ContractError::Assertion("fixture device name"))?,
        DeviceKind::Cli,
        T0,
    ))
}

/// Runs every Identity contract case against `backend`.
pub async fn run_identity_contract<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    account_round_trip(backend).await?;
    account_email_unique(backend).await?;
    account_update_visible(backend).await?;
    session_round_trip(backend).await?;
    device_round_trip(backend).await?;
    rollback_on_drop(backend).await?;
    rollback_after_update(backend).await?;
    missing_returns_none(backend).await?;
    credential_and_recovery_round_trip(backend).await?;
    two_factor_and_invitation_round_trip(backend).await?;
    session_token_lookup_and_device_delete(backend).await?;
    emergency_access_and_machine_round_trip(backend).await?;
    Ok(())
}

async fn account_round_trip<B: IdentityBackend + ?Sized>(backend: &B) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(1, "round-trip@example.com")?;
    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_account(account.id()).await? == Some(account.clone()),
        "account not found after commit",
    )?;
    ensure(
        uow.find_account_by_email("round-trip@example.com").await? == Some(account),
        "account not found by exact email",
    )?;
    Ok(())
}

async fn account_email_unique<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let first = fixture_account(1, "duplicate@example.com")?;
    let second = fixture_account(2, "duplicate@example.com")?;

    let mut uow = backend.begin().await?;
    uow.put_account(&first).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.put_account(&second).await == Err(StoreError::Conflict),
        "duplicate exact email was accepted",
    )?;
    drop(uow);

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_account(second.id()).await?.is_none(),
        "rejected duplicate became visible",
    )?;

    let mut uow = backend.begin().await?;
    uow.put_account(&first).await?;
    uow.commit().await?;
    Ok(())
}

async fn account_update_visible<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let mut account = fixture_account(1, "update@example.com")?;
    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.commit().await?;

    let verified_at = Timestamp::from_secs(1_100);
    account.verify_email(verified_at)?;
    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    let stored = uow
        .get_account(account.id())
        .await?
        .ok_or(ContractError::Assertion("updated account disappeared"))?;
    ensure(
        stored.status() == AccountStatus::Active,
        "account status update was not persisted",
    )?;
    ensure(
        stored.email_verified_at() == Some(verified_at),
        "account verification time was not persisted",
    )?;
    Ok(())
}

async fn session_round_trip<B: IdentityBackend + ?Sized>(backend: &B) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(1, "session@example.com")?;
    let account_id = account.id();
    let mut session = fixture_session(2, account_id)?;

    let device = fixture_device(9_002, account_id)?;
    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.put_device(&device).await?;
    uow.put_session(&session).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_session(session.id()).await? == Some(session.clone()),
        "session not found after commit",
    )?;

    session.activate(Timestamp::from_secs(1_010))?;
    let mut uow = backend.begin().await?;
    uow.put_session(&session).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_session(session.id())
            .await?
            .map(|stored| stored.state())
            == Some(SessionState::Active),
        "session activation was not persisted",
    )?;
    Ok(())
}

async fn device_round_trip<B: IdentityBackend + ?Sized>(backend: &B) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(1, "device@example.com")?;
    let device = fixture_device(3, account.id())?;

    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.put_device(&device).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_device(device.id()).await? == Some(device),
        "device not found after commit",
    )?;
    Ok(())
}

async fn rollback_on_drop<B: IdentityBackend + ?Sized>(backend: &B) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(1, "rollback@example.com")?;
    {
        let mut uow = backend.begin().await?;
        uow.put_account(&account).await?;
    }

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_account(account.id()).await?.is_none(),
        "write survived a dropped unit of work",
    )?;
    Ok(())
}

async fn rollback_after_update<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(1, "rollback-update@example.com")?;
    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.commit().await?;

    {
        let mut uow = backend.begin().await?;
        let mut account = uow
            .get_account(account.id())
            .await?
            .ok_or(ContractError::Assertion("seeded account disappeared"))?;
        account.verify_email(Timestamp::from_secs(1_100))?;
        uow.put_account(&account).await?;
    }

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_account(account.id())
            .await?
            .map(|stored| stored.status())
            == Some(AccountStatus::PendingVerification),
        "dropped update changed committed state",
    )?;
    Ok(())
}

async fn missing_returns_none<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let mut uow = backend.begin().await?;
    ensure(
        uow.get_account(AccountId::from_uuid(uuid(404)))
            .await?
            .is_none(),
        "unknown account was found",
    )?;
    ensure(
        uow.get_session(SessionId::from_uuid(uuid(405)))
            .await?
            .is_none(),
        "unknown session was found",
    )?;
    ensure(
        uow.get_device(DeviceId::from_uuid(uuid(406)))
            .await?
            .is_none(),
        "unknown device was found",
    )?;
    Ok(())
}

async fn credential_and_recovery_round_trip<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(10, "cred@example.com")?;
    let cred = CredentialRecord::create(
        CredentialId::from_uuid(uuid(11)),
        account.id(),
        OpaqueRecord::new(vec![1, 2, 3, 4])?,
        T0,
    );
    let rec = RecoveryEnrollment::enroll(
        RecoveryId::from_uuid(uuid(12)),
        account.id(),
        OpaqueRecord::new(vec![5, 6, 7, 8])?,
        T0,
    );

    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.put_credential(&cred).await?;
    uow.put_recovery(&rec).await?;
    uow.record_event(&DomainEvent::AccountRegistered {
        account_id: account.id(),
        now: T0,
    })
    .await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    let got_cred = uow
        .get_credential_by_account(account.id())
        .await?
        .ok_or(ContractError::Assertion("credential missing"))?;
    ensure(got_cred == cred, "credential mismatch")?;
    let got_rec = uow
        .get_recovery_by_account(account.id())
        .await?
        .ok_or(ContractError::Assertion("recovery missing"))?;
    ensure(got_rec == rec, "recovery mismatch")?;
    Ok(())
}

async fn two_factor_and_invitation_round_trip<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(20, "2fa@example.com")?;
    let mut factor = TwoFactorEnrollment::enroll_with_material(
        TwoFactorId::from_uuid(uuid(21)),
        account.id(),
        TwoFactorMethod::Totp,
        OpaqueRecord::new(vec![9, 10, 11])?,
        SecretDigest::from_bytes([0x22; 32]),
        1,
    );
    factor.confirm(T0)?;

    let inv = Invitation::issue(
        InvitationId::from_uuid(uuid(22)),
        Email::parse("invitee@example.com")?,
        SecretDigest::from_bytes([0x33; 32]),
        T0,
        Timestamp::from_secs(2_000),
    )?;
    let dup_inv = Invitation::issue(
        InvitationId::from_uuid(uuid(23)),
        Email::parse("other@example.com")?,
        SecretDigest::from_bytes([0x33; 32]),
        T0,
        Timestamp::from_secs(2_000),
    )?;

    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.put_two_factor(&factor).await?;
    uow.put_invitation(&inv).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.put_invitation(&dup_inv).await == Err(StoreError::Conflict),
        "duplicate invitation digest must conflict",
    )?;

    let mut uow = backend.begin().await?;
    let factors = uow.list_two_factors(account.id()).await?;
    ensure(factors.len() == 1 && factors[0] == factor, "2fa mismatch")?;
    let got_inv = uow
        .find_invitation_by_digest(SecretDigest::from_bytes([0x33; 32]))
        .await?
        .ok_or(ContractError::Assertion("invitation missing"))?;
    ensure(got_inv == inv, "invitation mismatch")?;
    Ok(())
}

async fn session_token_lookup_and_device_delete<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let account = fixture_account(30, "sess@example.com")?;
    let device = fixture_device(31, account.id())?;
    let policy = SessionPolicy::new(Seconds::from_secs(100), Seconds::from_secs(1_000))?;
    let digest = SecretDigest::from_bytes([0x44; 32]);
    let session = Session::issue_with_token(
        SessionId::from_uuid(uuid(32)),
        account.id(),
        device.id(),
        digest,
        T0,
        policy,
    )?;

    let mut uow = backend.begin().await?;
    uow.put_account(&account).await?;
    uow.put_device(&device).await?;
    uow.put_session(&session).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    let by_digest = uow
        .find_session_by_token_digest(digest)
        .await?
        .ok_or(ContractError::Assertion("session by digest missing"))?;
    ensure(by_digest == session, "session by digest mismatch")?;
    let listed = uow.list_sessions_by_account(account.id()).await?;
    ensure(listed.len() == 1, "expected 1 listed session")?;
    uow.delete_device(device.id()).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    ensure(
        uow.get_device(device.id()).await?.is_none(),
        "deleted device still present",
    )?;
    Ok(())
}

async fn emergency_access_and_machine_round_trip<B: IdentityBackend + ?Sized>(
    backend: &B,
) -> Result<(), ContractError> {
    backend.reset().await?;
    let grantor = fixture_account(40, "grantor@example.com")?;
    let grantee = fixture_account(41, "grantee@example.com")?;
    let mut ea = EmergencyAccessGrant::invite(
        EmergencyAccessId::from_uuid(uuid(42)),
        grantor.id(),
        grantee.id(),
        Seconds::from_secs(3600),
        T0,
    )?;
    ea.confirm()?;
    ea.initiate_recovery(Timestamp::from_secs(1_100))?;

    let mut machine = MachineIdentity::register(
        MachineIdentityId::from_uuid(uuid(43)),
        OrganizationId::from_uuid(uuid(44)),
        DisplayName::parse("runner").map_err(|_| ContractError::Assertion("name"))?,
    );
    machine.set_scopes(vec![TokenScope::ReadSecrets, TokenScope::WriteSecrets])?;
    let tok_digest = SecretDigest::from_bytes([0x55; 32]);
    machine.issue_token(tok_digest, Timestamp::from_secs(5_000))?;

    let mut uow = backend.begin().await?;
    uow.put_account(&grantor).await?;
    uow.put_account(&grantee).await?;
    uow.put_emergency_access(&ea).await?;
    uow.put_machine_identity(&machine).await?;
    uow.commit().await?;

    let mut uow = backend.begin().await?;
    let got_ea = uow
        .get_emergency_access(ea.id())
        .await?
        .ok_or(ContractError::Assertion("ea missing"))?;
    ensure(got_ea == ea, "ea mismatch")?;
    let got_mach = uow
        .find_machine_by_token_digest(tok_digest)
        .await?
        .ok_or(ContractError::Assertion("machine missing"))?;
    ensure(got_mach == machine, "machine mismatch")?;
    Ok(())
}
