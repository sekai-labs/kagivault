//! Invitation, OPAQUE registration, OPAQUE login, and recovery use cases.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_domain::{
    Account, AccountId, AccountPublicKeys, AccountStatus, CredentialId, CredentialRecord, Device,
    DisplayName, DomainEvent, Email, Invitation, InvitationId, OpaqueRecord, RecoveryEnrollment,
    RecoveryId, Seconds, Session, SessionId, SessionPolicy, SessionState, Timestamp,
    TwoFactorEnrollment,
};

use crate::error::ApplicationError;
use crate::identity::mint_token_256;
use crate::identity::sessions::require_active_account;
use crate::ports::{
    Clock, Entropy, FactorCipherPort, IdGenerator, IdentityUnitOfWorkFactory,
    KeyBundleVerifierPort, MailerPort, OpaqueLoginStart, OpaqueServerPort, RateLimiterPort,
    TokenHasher,
};

/// Lifetime of an email-verification token.
pub const EMAIL_VERIFICATION_TTL_SECS: i64 = 24 * 60 * 60;

fn decode_invitation_token(token: &[u8]) -> Result<Vec<u8>, ApplicationError> {
    let text = core::str::from_utf8(token).map_err(|_| ApplicationError::Forbidden)?;
    STANDARD
        .decode(text.trim())
        .map_err(|_| ApplicationError::Forbidden)
}

const SESSION_TOKEN_LEN: usize = 32;
const INVITE_TOKEN_LEN: usize = 32;
const MAX_LOGIN_FAILURES: u32 = 5;
const LOCKOUT_DURATION_SECS: u64 = 300;

/// Output of creating an invitation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedInvitation {
    /// Invitation identifier.
    pub id: InvitationId,
    /// Raw 256-bit invitation token (delivered once; only digest is stored).
    pub raw_token: [u8; INVITE_TOKEN_LEN],
}

/// Operator/admin creates an invitation for invite-only registration.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn create_invitation(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    mailer: &dyn MailerPort,
    email: Email,
    ttl: Seconds,
) -> Result<CreatedInvitation, ApplicationError> {
    let now = clock.now();
    let expires_at = now
        .checked_add(ttl)
        .ok_or(kagivault_domain::DomainError::TimestampOverflow)?;
    let (raw_token, digest) = mint_token_256(entropy, hasher)?;
    let id = InvitationId::from_uuid(ids.next_uuid());
    let invitation = Invitation::issue(id, email.clone(), digest, now, expires_at)?;

    let mut uow = factory.begin().await?;
    uow.put_invitation(&invitation).await?;
    uow.record_event(&DomainEvent::OperatorAction {
        action: "create_invitation",
        target_account_id: None,
        now,
    })
    .await?;
    uow.commit().await?;

    let encoded = STANDARD.encode(raw_token);
    let _ = mailer.send_invitation(email.as_str(), &encoded).await;
    Ok(CreatedInvitation { id, raw_token })
}

/// Output of `register_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterStartOutput {
    /// Pre-allocated account identifier (used as OPAQUE credential identifier).
    pub account_id: AccountId,
    /// OPAQUE registration response bytes.
    pub opaque_response: Vec<u8>,
}

/// Starts OPAQUE registration. When `invite_only` is true, `invite_token` must
/// match a valid, unexpired invitation for `email`.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn register_start(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    opaque: &dyn OpaqueServerPort,
    email: &Email,
    invite_only: bool,
    invite_token: Option<&[u8]>,
    opaque_request: &[u8],
) -> Result<RegisterStartOutput, ApplicationError> {
    let mut uow = factory.begin().await?;
    if uow.find_account_by_email(email.as_str()).await?.is_some() {
        return Err(ApplicationError::Conflict);
    }
    if invite_only {
        let token = invite_token.ok_or(ApplicationError::Forbidden)?;
        let decoded = decode_invitation_token(token)?;
        let digest = hasher.sha256(&decoded);
        let invitation = uow
            .find_invitation_by_digest(digest)
            .await?
            .ok_or(ApplicationError::Forbidden)?;
        if invitation.email() != email || !invitation.is_acceptable(clock.now()) {
            return Err(ApplicationError::Forbidden);
        }
    }
    let account_id = AccountId::from_uuid(ids.next_uuid());
    let opaque_response = opaque
        .registration_start(account_id.as_uuid().as_bytes(), opaque_request)
        .map_err(|_| ApplicationError::Crypto)?;
    Ok(RegisterStartOutput {
        account_id,
        opaque_response,
    })
}

/// Finishes OPAQUE registration, persists account + credential, consumes
/// invitation if invite-only, and sends verification mail.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn register_finish(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    opaque: &dyn OpaqueServerPort,
    mailer: &dyn MailerPort,
    account_id: AccountId,
    email: Email,
    display_name: DisplayName,
    invite_only: bool,
    invite_token: Option<&[u8]>,
    opaque_upload: &[u8],
) -> Result<AccountId, ApplicationError> {
    register_finish_with_salt(
        factory,
        clock,
        ids,
        hasher,
        opaque,
        mailer,
        account_id,
        email,
        display_name,
        invite_only,
        invite_token,
        opaque_upload,
        None,
    )
    .await
}

/// Completes OPAQUE registration and stores the client's 16-byte Argon2id salt.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn register_finish_with_salt(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    opaque: &dyn OpaqueServerPort,
    _mailer: &dyn MailerPort,
    account_id: AccountId,
    email: Email,
    display_name: DisplayName,
    invite_only: bool,
    invite_token: Option<&[u8]>,
    opaque_upload: &[u8],
    kdf_salt: Option<[u8; 16]>,
) -> Result<AccountId, ApplicationError> {
    let password_file_bytes = opaque
        .registration_finish(opaque_upload)
        .map_err(|_| ApplicationError::Crypto)?;
    let password_file = OpaqueRecord::new(password_file_bytes)?;
    let now = clock.now();

    let mut uow = factory.begin().await?;
    if uow.find_account_by_email(email.as_str()).await?.is_some() {
        return Err(ApplicationError::Conflict);
    }

    let account = Account::register(account_id, email.clone(), display_name, now);
    uow.put_account(&account).await?;

    if invite_only {
        let token = invite_token.ok_or(ApplicationError::Forbidden)?;
        let decoded = decode_invitation_token(token)?;
        let digest = hasher.sha256(&decoded);
        let mut invitation = uow
            .find_invitation_by_digest(digest)
            .await?
            .ok_or(ApplicationError::Forbidden)?;
        if invitation.email() != &email {
            return Err(ApplicationError::Forbidden);
        }
        invitation.accept(account_id, now)?;
        uow.put_invitation(&invitation).await?;
        uow.record_event(&DomainEvent::InvitationConsumed {
            invitation_id: invitation.id(),
            account_id,
            now,
        })
        .await?;
    }

    let cred = CredentialRecord::create(
        CredentialId::from_uuid(ids.next_uuid()),
        account_id,
        password_file,
        now,
    )
    .with_kdf_salt(kdf_salt.unwrap_or([0u8; 16]));
    uow.put_credential(&cred).await?;
    uow.record_event(&DomainEvent::AccountRegistered { account_id, now })
        .await?;
    uow.commit().await?;
    Ok(account_id)
}

/// Completes OPAQUE registration, verifies and stores the self-signed public
/// key bundle, and persists the client's Argon2id salt.
#[allow(clippy::too_many_arguments)]
pub async fn register_finish_with_key_bundle(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    opaque: &dyn OpaqueServerPort,
    key_verifier: &dyn KeyBundleVerifierPort,
    account_id: AccountId,
    email: Email,
    display_name: DisplayName,
    invite_only: bool,
    invite_token: Option<&[u8]>,
    opaque_upload: &[u8],
    kdf_salt: Option<[u8; 16]>,
    agreement_public_key: [u8; 32],
    signing_public_key: [u8; 32],
    bundle_signature: [u8; 64],
) -> Result<AccountId, ApplicationError> {
    key_verifier
        .verify_key_bundle(
            &agreement_public_key,
            &signing_public_key,
            &bundle_signature,
        )
        .map_err(|_| ApplicationError::Crypto)?;

    let password_file_bytes = opaque
        .registration_finish(opaque_upload)
        .map_err(|_| ApplicationError::Crypto)?;
    let password_file = OpaqueRecord::new(password_file_bytes)?;
    let now = clock.now();

    let mut uow = factory.begin().await?;
    if uow.find_account_by_email(email.as_str()).await?.is_some() {
        return Err(ApplicationError::Conflict);
    }
    let account = Account::register(account_id, email.clone(), display_name, now);
    uow.put_account(&account).await?;
    uow.put_account_keys(&AccountPublicKeys {
        account_id,
        agreement_public_key,
        signing_public_key,
        bundle_signature,
        created_at: now,
    })
    .await?;
    if invite_only {
        let token = invite_token.ok_or(ApplicationError::Forbidden)?;
        let decoded = decode_invitation_token(token)?;
        let digest = hasher.sha256(&decoded);
        let mut invitation = uow
            .find_invitation_by_digest(digest)
            .await?
            .ok_or(ApplicationError::Forbidden)?;
        if invitation.email() != &email {
            return Err(ApplicationError::Forbidden);
        }
        invitation.accept(account_id, now)?;
        uow.put_invitation(&invitation).await?;
        uow.record_event(&DomainEvent::InvitationConsumed {
            invitation_id: invitation.id(),
            account_id,
            now,
        })
        .await?;
    }
    let cred = CredentialRecord::create(
        CredentialId::from_uuid(ids.next_uuid()),
        account_id,
        password_file,
        now,
    )
    .with_kdf_salt(kdf_salt.unwrap_or([0u8; 16]));
    uow.put_credential(&cred).await?;
    uow.record_event(&DomainEvent::AccountRegistered { account_id, now })
        .await?;
    uow.commit().await?;
    Ok(account_id)
}

/// Seals an account id and expiry into an opaque email-verification token.
pub fn issue_email_verification_token(
    cipher: &dyn FactorCipherPort,
    account_id: AccountId,
    now: Timestamp,
) -> Result<String, ApplicationError> {
    let expires_at = now
        .as_secs()
        .checked_add(EMAIL_VERIFICATION_TTL_SECS)
        .ok_or(ApplicationError::Crypto)?;
    let mut plaintext = Vec::with_capacity(24);
    plaintext.extend_from_slice(account_id.as_uuid().as_bytes());
    plaintext.extend_from_slice(&expires_at.to_be_bytes());
    let encrypted = cipher
        .encrypt_factor(1, &plaintext)
        .map_err(|_| ApplicationError::Crypto)?;
    Ok(STANDARD.encode(encrypted))
}

/// Verifies an email token and activates the account.
pub async fn verify_email_with_token(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    cipher: &dyn FactorCipherPort,
    token: &str,
) -> Result<(), ApplicationError> {
    let encrypted = STANDARD
        .decode(token.trim())
        .map_err(|_| ApplicationError::Unauthorized)?;
    let plaintext = cipher
        .decrypt_factor(1, &encrypted)
        .map_err(|_| ApplicationError::Unauthorized)?;
    if plaintext.len() != 24 {
        return Err(ApplicationError::Unauthorized);
    }
    let uuid =
        uuid::Uuid::from_slice(&plaintext[..16]).map_err(|_| ApplicationError::Unauthorized)?;
    let expires_at = i64::from_be_bytes(
        plaintext[16..24]
            .try_into()
            .map_err(|_| ApplicationError::Unauthorized)?,
    );
    let now = clock.now();
    if now.as_secs() > expires_at {
        return Err(ApplicationError::Unauthorized);
    }
    let account_id = AccountId::from_uuid(uuid);
    let mut uow = factory.begin().await?;
    let mut account = uow
        .get_account(account_id)
        .await?
        .ok_or(ApplicationError::Unauthorized)?;
    account.verify_email(now)?;
    uow.put_account(&account).await?;
    uow.commit().await?;
    Ok(())
}

/// Output of `login_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginStartOutput {
    /// Account identifier if found (used internally by caller for `login_finish`).
    pub account_id: Option<AccountId>,
    /// OPAQUE KE2 response.
    pub opaque_response: Vec<u8>,
    /// Server login state to pass to `login_finish`.
    pub opaque_state: Vec<u8>,
    /// Stored 16-byte Argon2id salt (all zeroes when unknown).
    pub account_salt: [u8; 16],
}

/// Starts OPAQUE login with rate limiting and dummy evaluation on unknown email.
pub async fn login_start(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    rate_limiter: &dyn RateLimiterPort,
    opaque: &dyn OpaqueServerPort,
    email: &str,
    rate_limit_key: &str,
    opaque_request: &[u8],
) -> Result<LoginStartOutput, ApplicationError> {
    let now = clock.now();
    if !rate_limiter
        .check_and_record(rate_limit_key, 10, Seconds::from_secs(60), now)
        .await?
    {
        return Err(ApplicationError::RateLimited);
    }

    let mut uow = factory.begin().await?;
    let account = uow.find_account_by_email(email).await?;
    let (account_id, password_file, account_salt) = match account {
        Some(acct) if acct.status() == AccountStatus::Active => {
            let cred = uow.get_credential_by_account(acct.id()).await?;
            if cred.as_ref().is_some_and(|c| c.is_locked(now)) {
                return Err(ApplicationError::RateLimited);
            }
            (
                Some(acct.id()),
                cred.as_ref().map(|c| c.password_file().as_bytes().to_vec()),
                cred.map_or([0u8; 16], |c| c.kdf_salt()),
            )
        }
        _ => (None, None, [0u8; 16]),
    };

    let cred_id_bytes = account_id
        .map(|id| *id.as_uuid().as_bytes())
        .unwrap_or([0u8; 16]);
    let OpaqueLoginStart { response, state } = opaque
        .login_start(&cred_id_bytes, password_file.as_deref(), opaque_request)
        .map_err(|_| ApplicationError::Crypto)?;

    Ok(LoginStartOutput {
        account_id,
        opaque_response: response,
        opaque_state: state,
        account_salt,
    })
}

/// Starts OPAQUE login against the account's recovery credential instead of
/// its primary login credential. The recovery record is consumed only in
/// [`use_recovery`] after the server verifies the client finalization.
pub async fn recovery_login_start(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    rate_limiter: &dyn RateLimiterPort,
    opaque: &dyn OpaqueServerPort,
    email: &str,
    rate_limit_key: &str,
    opaque_request: &[u8],
) -> Result<LoginStartOutput, ApplicationError> {
    let now = clock.now();
    if !rate_limiter
        .check_and_record(rate_limit_key, 10, Seconds::from_secs(60), now)
        .await?
    {
        return Err(ApplicationError::RateLimited);
    }

    let mut uow = factory.begin().await?;
    let account = uow.find_account_by_email(email).await?;
    let (account_id, recovery_file, account_salt) = match account {
        Some(acct) if acct.status() == AccountStatus::Active => {
            let rec = uow.get_recovery_by_account(acct.id()).await?;
            let active = rec.as_ref().filter(|r| r.is_active());
            let salt = match uow.get_credential_by_account(acct.id()).await? {
                Some(cred) => cred.kdf_salt(),
                None => [0u8; 16],
            };
            (
                Some(acct.id()),
                active.map(|r| r.recovery_file().as_bytes().to_vec()),
                salt,
            )
        }
        _ => (None, None, [0u8; 16]),
    };

    let cred_id_bytes = account_id
        .map(|id| *id.as_uuid().as_bytes())
        .unwrap_or([0u8; 16]);
    let OpaqueLoginStart { response, state } = opaque
        .login_start(&cred_id_bytes, recovery_file.as_deref(), opaque_request)
        .map_err(|_| ApplicationError::Crypto)?;

    Ok(LoginStartOutput {
        account_id,
        opaque_response: response,
        opaque_state: state,
        account_salt,
    })
}

/// Output of `login_finish`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedSession {
    /// Session identifier.
    pub session_id: SessionId,
    /// Raw 256-bit session token (never persisted; only SHA-256 digest is stored).
    pub raw_token: [u8; SESSION_TOKEN_LEN],
    /// Whether the session requires second-factor completion before becoming active.
    pub requires_two_factor: bool,
}

/// Finishes OPAQUE login, updates lockout counters, and issues a session.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn login_finish(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    opaque: &dyn OpaqueServerPort,
    device: Device,
    policy: SessionPolicy,
    opaque_state: &[u8],
    opaque_finalization: &[u8],
) -> Result<IssuedSession, ApplicationError> {
    let now = clock.now();
    let account_id = device.account_id();

    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, account_id).await?;
    let mut cred = uow
        .get_credential_by_account(account_id)
        .await?
        .ok_or(ApplicationError::Unauthorized)?;
    if cred.is_locked(now) {
        return Err(ApplicationError::RateLimited);
    }

    if opaque
        .login_finish(opaque_state, opaque_finalization)
        .is_err()
    {
        cred.record_failure(
            now,
            MAX_LOGIN_FAILURES,
            Seconds::from_secs(LOCKOUT_DURATION_SECS),
        )?;
        uow.put_credential(&cred).await?;
        uow.record_event(&DomainEvent::LoginFailed { account_id, now })
            .await?;
        uow.commit().await?;
        return Err(ApplicationError::Unauthorized);
    }

    cred.record_success();
    uow.put_credential(&cred).await?;
    uow.put_device(&device).await?;

    let factors = uow.list_two_factors(account_id).await?;
    let requires_two_factor = factors.iter().any(TwoFactorEnrollment::is_active);

    let (raw_token, digest) = mint_token_256(entropy, hasher)?;
    let session_id = SessionId::from_uuid(ids.next_uuid());
    let device_id = device.id();
    let mut session =
        Session::issue_with_token(session_id, account_id, device_id, digest, now, policy)?;
    if !requires_two_factor {
        session.activate(now)?;
    }

    uow.put_session(&session).await?;
    uow.record_event(&DomainEvent::SessionIssued {
        account_id,
        session_id,
        device_id,
        now,
    })
    .await?;
    if !requires_two_factor {
        uow.record_event(&DomainEvent::LoginSucceeded {
            account_id,
            session_id,
            device_id,
            now,
        })
        .await?;
    }
    uow.commit().await?;

    Ok(IssuedSession {
        session_id,
        raw_token,
        requires_two_factor,
    })
}

/// Rotates an active session on privilege change, returning the new session ID and raw token.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn enroll_recovery(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    opaque: &dyn OpaqueServerPort,
    principal: AccountId,
    recovery_upload: &[u8],
) -> Result<RecoveryId, ApplicationError> {
    let now = clock.now();
    let file_bytes = opaque
        .registration_finish(recovery_upload)
        .map_err(|_| ApplicationError::Crypto)?;
    let file = OpaqueRecord::new(file_bytes)?;

    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let rec = match uow.get_recovery_by_account(principal).await? {
        Some(mut existing) => {
            existing.replace(file, now)?;
            existing
        }
        None => {
            RecoveryEnrollment::enroll(RecoveryId::from_uuid(ids.next_uuid()), principal, file, now)
        }
    };
    let id = rec.id();
    uow.put_recovery(&rec).await?;
    uow.commit().await?;
    Ok(id)
}

/// Uses a recovery credential to set a new login credential, invalidating the
/// old recovery credential and revoking all existing sessions.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn use_recovery(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    opaque: &dyn OpaqueServerPort,
    principal: AccountId,
    opaque_state: &[u8],
    opaque_finalization: &[u8],
    new_login_upload: &[u8],
    replacement_recovery_upload: Option<&[u8]>,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    if opaque
        .login_finish(opaque_state, opaque_finalization)
        .is_err()
    {
        return Err(ApplicationError::Unauthorized);
    }
    let new_login_bytes = opaque
        .registration_finish(new_login_upload)
        .map_err(|_| ApplicationError::Crypto)?;
    let new_login_file = OpaqueRecord::new(new_login_bytes)?;

    let replacement_file = match replacement_recovery_upload {
        Some(upload) => {
            let bytes = opaque
                .registration_finish(upload)
                .map_err(|_| ApplicationError::Crypto)?;
            Some(OpaqueRecord::new(bytes)?)
        }
        None => None,
    };

    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let mut rec = uow
        .get_recovery_by_account(principal)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    let recovery_id = rec.id();
    rec.consume(now)?;
    if let Some(next_file) = replacement_file {
        rec.replace(next_file, now)?;
    }
    uow.put_recovery(&rec).await?;

    let mut cred = uow
        .get_credential_by_account(principal)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    cred.rotate(new_login_file, now)?;
    uow.put_credential(&cred).await?;

    for mut sess in uow.list_sessions_by_account(principal).await? {
        if sess.state() != SessionState::Revoked {
            sess.revoke();
            uow.put_session(&sess).await?;
        }
    }

    uow.record_event(&DomainEvent::RecoveryUsed {
        account_id: principal,
        recovery_id,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}
