//! Session, device, 2FA, machine identity, and account lifecycle use cases.

use kagivault_domain::{
    AccountId, AccountStatus, Device, DeviceId, DeviceKind, DeviceName, DisplayName, DomainEvent,
    EmergencyAccessGrant, EmergencyAccessId, MachineIdentity, MachineIdentityId, OpaqueRecord,
    OrgAction, OrganizationId, Seconds, Session, SessionId, SessionPolicy, SessionState,
    TokenScope, TwoFactorEnrollment, TwoFactorId, TwoFactorMethod, TwoFactorPolicy,
};

use crate::error::ApplicationError;
use crate::identity::IssuedSession;
use crate::identity::totp;
use crate::organization::require_org_action;
use crate::ports::{
    Clock, Entropy, FactorCipherPort, IdGenerator, IdentityUnitOfWork, IdentityUnitOfWorkFactory,
    MailerPort, OrganizationUnitOfWorkFactory, TokenHasher,
};

const MACHINE_TOKEN_LEN: usize = 32;

/// Confirms email ownership for the principal's account.
pub async fn verify_email(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
) -> Result<(), ApplicationError> {
    let mut uow = factory.begin().await?;
    let mut account = uow
        .get_account(principal)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    account.verify_email(clock.now())?;
    uow.put_account(&account).await?;
    uow.commit().await?;
    Ok(())
}

/// Activates a pending session after its second factor completes.
pub async fn activate_session(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    session_id: SessionId,
) -> Result<(), ApplicationError> {
    let mut uow = factory.begin().await?;
    let mut session = uow
        .get_session(session_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if session.account_id() != principal {
        return Err(ApplicationError::NotFound);
    }
    require_active_account(&mut *uow, principal).await?;
    session.activate(clock.now())?;
    uow.put_session(&session).await?;
    uow.commit().await?;
    Ok(())
}

/// Extends a session's idle deadline up to its absolute deadline.
pub async fn refresh_session(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    session_id: SessionId,
) -> Result<(), ApplicationError> {
    let mut uow = factory.begin().await?;
    let mut session = uow
        .get_session(session_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if session.account_id() != principal {
        return Err(ApplicationError::NotFound);
    }
    require_active_account(&mut *uow, principal).await?;
    session.refresh(clock.now())?;
    uow.put_session(&session).await?;
    uow.commit().await?;
    Ok(())
}

/// Revokes a session. Repeated revocation succeeds.
pub async fn revoke_session(
    factory: &dyn IdentityUnitOfWorkFactory,
    principal: AccountId,
    session_id: SessionId,
) -> Result<(), ApplicationError> {
    let mut uow = factory.begin().await?;
    let mut session = uow
        .get_session(session_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if session.account_id() != principal {
        return Err(ApplicationError::NotFound);
    }
    session.revoke();
    uow.put_session(&session).await?;
    uow.commit().await?;
    Ok(())
}

/// Registers a device for the principal's account.
pub async fn register_device(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    name: DeviceName,
    kind: DeviceKind,
) -> Result<DeviceId, ApplicationError> {
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let device = Device::register(
        DeviceId::from_uuid(ids.next_uuid()),
        principal,
        name,
        kind,
        clock.now(),
    );
    let device_id = device.id();
    uow.put_device(&device).await?;
    uow.commit().await?;
    Ok(device_id)
}

pub(super) async fn require_active_account(
    uow: &mut dyn IdentityUnitOfWork,
    principal: AccountId,
) -> Result<(), ApplicationError> {
    let account = uow
        .get_account(principal)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    match account.status() {
        AccountStatus::Active => Ok(()),
        AccountStatus::Deleted => Err(ApplicationError::NotFound),
        AccountStatus::PendingVerification | AccountStatus::Disabled => {
            Err(ApplicationError::Forbidden)
        }
    }
}

pub(crate) fn mint_token_256(
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
) -> Result<([u8; 32], kagivault_domain::SecretDigest), ApplicationError> {
    let mut raw = [0u8; 32];
    entropy
        .fill(&mut raw)
        .map_err(|_| ApplicationError::Crypto)?;
    let digest = hasher.sha256(&raw);
    Ok((raw, digest))
}

#[allow(clippy::too_many_arguments)]
pub async fn rotate_session(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    principal: AccountId,
    session_id: SessionId,
    policy: SessionPolicy,
) -> Result<IssuedSession, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let mut old_session = uow
        .get_session(session_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if old_session.account_id() != principal {
        return Err(ApplicationError::NotFound);
    }

    let (raw_token, new_digest) = mint_token_256(entropy, hasher)?;
    let new_id = SessionId::from_uuid(ids.next_uuid());
    let new_session = old_session.rotate(new_id, new_digest, now, policy)?;

    uow.put_session(&old_session).await?;
    uow.put_session(&new_session).await?;
    uow.record_event(&DomainEvent::SessionRotated {
        account_id: principal,
        old_session_id: session_id,
        new_session_id: new_id,
        now,
    })
    .await?;
    uow.commit().await?;

    Ok(IssuedSession {
        session_id: new_id,
        raw_token,
        requires_two_factor: false,
    })
}

/// Records step-up re-authentication on an active session and rotates it.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn step_up_session(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    principal: AccountId,
    session_id: SessionId,
    policy: SessionPolicy,
) -> Result<IssuedSession, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let mut old_session = uow
        .get_session(session_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if old_session.account_id() != principal {
        return Err(ApplicationError::NotFound);
    }
    old_session.record_step_up(now)?;

    let (raw_token, new_digest) = mint_token_256(entropy, hasher)?;
    let new_id = SessionId::from_uuid(ids.next_uuid());
    let new_session = old_session.rotate(new_id, new_digest, now, policy)?;

    uow.put_session(&old_session).await?;
    uow.put_session(&new_session).await?;
    uow.record_event(&DomainEvent::SessionRotated {
        account_id: principal,
        old_session_id: session_id,
        new_session_id: new_id,
        now,
    })
    .await?;
    uow.commit().await?;

    Ok(IssuedSession {
        session_id: new_id,
        raw_token,
        requires_two_factor: false,
    })
}

/// Confirms a second-factor enrollment and emits `TwoFactorEnrolled`.
pub async fn confirm_two_factor(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    method: TwoFactorMethod,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let factors = uow.list_two_factors(principal).await?;
    let mut factor = factors
        .into_iter()
        .find(|f| f.method() == method && f.removed_at().is_none())
        .ok_or(ApplicationError::NotFound)?;
    factor.confirm(now)?;
    uow.put_two_factor(&factor).await?;
    uow.record_event(&DomainEvent::TwoFactorEnrolled {
        account_id: principal,
        method,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Enrolls a second-factor method with raw material under the deployment key.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn enroll_two_factor(
    factory: &dyn IdentityUnitOfWorkFactory,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    principal: AccountId,
    method: TwoFactorMethod,
    key_version: u32,
    plaintext_material: &[u8],
) -> Result<TwoFactorId, ApplicationError> {
    let encrypted = cipher
        .encrypt_factor(key_version, plaintext_material)
        .map_err(|_| ApplicationError::Crypto)?;
    let digest = hasher.sha256(&encrypted);
    let record = OpaqueRecord::new(encrypted)?;
    let id = TwoFactorId::from_uuid(ids.next_uuid());

    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let enrollment = TwoFactorEnrollment::enroll_with_material(
        id,
        principal,
        method,
        record,
        digest,
        key_version,
    );
    uow.put_two_factor(&enrollment).await?;
    uow.commit().await?;
    Ok(id)
}

fn encrypt_material(
    cipher: &dyn FactorCipherPort,
    hasher: &dyn TokenHasher,
    key_version: u32,
    plaintext: &[u8],
) -> Result<(OpaqueRecord, kagivault_domain::SecretDigest), ApplicationError> {
    let encrypted = cipher
        .encrypt_factor(key_version, plaintext)
        .map_err(|_| ApplicationError::Crypto)?;
    let digest = hasher.sha256(&encrypted);
    Ok((OpaqueRecord::new(encrypted)?, digest))
}

/// Starts TOTP enrollment and returns the base32 secret once for provisioning.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn enroll_totp_factor(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    entropy: &dyn Entropy,
    principal: AccountId,
    key_version: u32,
) -> Result<(TwoFactorId, [u8; 20]), ApplicationError> {
    let now = clock.now();
    let mut secret = [0u8; 20];
    entropy
        .fill(&mut secret)
        .map_err(|_| ApplicationError::Crypto)?;
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    for mut existing in uow.list_two_factors(principal).await? {
        if existing.method() == TwoFactorMethod::Totp && existing.removed_at().is_none() {
            if existing.is_active() {
                return Err(ApplicationError::Conflict);
            }
            existing.remove(
                now,
                TwoFactorPolicy {
                    require_two_factor: false,
                    remaining_confirmed_factors: 0,
                },
            )?;
            uow.put_two_factor(&existing).await?;
        }
    }
    let id = TwoFactorId::from_uuid(ids.next_uuid());
    let material = totp::encode_totp_material(0, &secret);
    let (record, digest) = encrypt_material(cipher, hasher, key_version, &material)?;
    let enrollment = TwoFactorEnrollment::enroll_with_material(
        id,
        principal,
        TwoFactorMethod::Totp,
        record,
        digest,
        key_version,
    );
    uow.put_two_factor(&enrollment).await?;
    uow.commit().await?;
    Ok((id, secret))
}

/// Enrolls one-time recovery codes, replacing any previous recovery codes.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn enroll_recovery_codes(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    entropy: &dyn Entropy,
    principal: AccountId,
    key_version: u32,
) -> Result<(TwoFactorId, Vec<String>), ApplicationError> {
    let now = clock.now();
    let mut codes = Vec::with_capacity(10);
    for _ in 0..10 {
        let mut raw = [0u8; 10];
        entropy
            .fill(&mut raw)
            .map_err(|_| ApplicationError::Crypto)?;
        let encoded = totp::base32_encode(&raw);
        codes.push(format!(
            "{}-{}-{}-{}",
            &encoded[0..4],
            &encoded[4..8],
            &encoded[8..12],
            &encoded[12..16]
        ));
    }
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    for mut existing in uow.list_two_factors(principal).await? {
        if existing.method() == TwoFactorMethod::RecoveryCode && existing.removed_at().is_none() {
            existing.remove(
                now,
                TwoFactorPolicy {
                    require_two_factor: false,
                    remaining_confirmed_factors: 0,
                },
            )?;
            uow.put_two_factor(&existing).await?;
        }
    }
    let id = TwoFactorId::from_uuid(ids.next_uuid());
    let material = codes.join("\n");
    let (record, digest) = encrypt_material(cipher, hasher, key_version, material.as_bytes())?;
    let mut enrollment = TwoFactorEnrollment::enroll_with_material(
        id,
        principal,
        TwoFactorMethod::RecoveryCode,
        record,
        digest,
        key_version,
    );
    enrollment.confirm(now)?;
    uow.put_two_factor(&enrollment).await?;
    uow.record_event(&DomainEvent::TwoFactorEnrolled {
        account_id: principal,
        method: TwoFactorMethod::RecoveryCode,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok((id, codes))
}

fn verify_totp_material(
    cipher: &dyn FactorCipherPort,
    hasher: &dyn TokenHasher,
    factor: &TwoFactorEnrollment,
    proof: &str,
    now: kagivault_domain::Timestamp,
) -> Result<(OpaqueRecord, kagivault_domain::SecretDigest, u32), ApplicationError> {
    let encrypted = factor
        .encrypted_material()
        .ok_or(ApplicationError::Crypto)?
        .as_bytes();
    let plaintext = cipher
        .decrypt_factor(factor.key_version(), encrypted)
        .map_err(|_| ApplicationError::Crypto)?;
    let (last_step, secret) =
        totp::decode_totp_material(&plaintext).ok_or(ApplicationError::Crypto)?;
    let step = totp::verify_totp(&secret, proof.trim(), now.as_secs(), last_step)
        .ok_or(ApplicationError::Unauthorized)?;
    let material = totp::encode_totp_material(step, &secret);
    let (record, digest) = encrypt_material(cipher, hasher, factor.key_version(), &material)?;
    Ok((record, digest, factor.key_version()))
}

fn verify_recovery_material(
    cipher: &dyn FactorCipherPort,
    hasher: &dyn TokenHasher,
    factor: &TwoFactorEnrollment,
    proof: &str,
) -> Result<(OpaqueRecord, kagivault_domain::SecretDigest, u32), ApplicationError> {
    let encrypted = factor
        .encrypted_material()
        .ok_or(ApplicationError::Crypto)?
        .as_bytes();
    let plaintext = cipher
        .decrypt_factor(factor.key_version(), encrypted)
        .map_err(|_| ApplicationError::Crypto)?;
    let text = core::str::from_utf8(&plaintext).map_err(|_| ApplicationError::Crypto)?;
    let candidate = proof.trim().to_ascii_uppercase();
    let mut remaining = Vec::new();
    let mut matched = false;
    for line in text.lines() {
        if !matched && line.trim().to_ascii_uppercase() == candidate && !candidate.is_empty() {
            matched = true;
        } else if !line.trim().is_empty() {
            remaining.push(line.trim().to_owned());
        }
    }
    if !matched {
        return Err(ApplicationError::Unauthorized);
    }
    let next = remaining.join("\n");
    let (record, digest) = encrypt_material(cipher, hasher, factor.key_version(), next.as_bytes())?;
    Ok((record, digest, factor.key_version()))
}

/// Generates a six-digit one-time code using OS entropy.
fn generate_numeric_code(entropy: &dyn Entropy) -> Result<String, ApplicationError> {
    let mut raw = [0u8; 4];
    entropy
        .fill(&mut raw)
        .map_err(|_| ApplicationError::Crypto)?;
    let value = u32::from_le_bytes(raw) % 1_000_000;
    Ok(format!("{value:06}"))
}

fn constant_time_eq_str(left: &str, right: &str) -> bool {
    let a = left.as_bytes();
    let b = right.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_email_material(
    cipher: &dyn FactorCipherPort,
    factor: &TwoFactorEnrollment,
    proof: &str,
    now: kagivault_domain::Timestamp,
) -> Result<(), ApplicationError> {
    let encrypted = factor
        .encrypted_material()
        .ok_or(ApplicationError::Crypto)?
        .as_bytes();
    let plaintext = cipher
        .decrypt_factor(factor.key_version(), encrypted)
        .map_err(|_| ApplicationError::Crypto)?;
    let stored = core::str::from_utf8(&plaintext).map_err(|_| ApplicationError::Crypto)?;
    let (code, expires) = stored
        .split_once(':')
        .ok_or(ApplicationError::Unauthorized)?;
    let expires = expires
        .parse::<i64>()
        .map_err(|_| ApplicationError::Unauthorized)?;
    if expires < now.as_secs()
        || code.len() != 6
        || !code.bytes().all(|b| b.is_ascii_digit())
        || !constant_time_eq_str(code, proof.trim())
    {
        return Err(ApplicationError::Unauthorized);
    }
    Ok(())
}

/// Formats an email one-time code with its expiry timestamp.
fn encode_email_code(code: &str, now: kagivault_domain::Timestamp) -> String {
    format!("{code}:{}", now.as_secs() + 300)
}

/// Enrolls an email one-time-code factor and sends the first code.
#[allow(clippy::too_many_arguments)]
pub async fn enroll_email_factor(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    entropy: &dyn Entropy,
    mailer: &dyn MailerPort,
    principal: AccountId,
    key_version: u32,
) -> Result<TwoFactorId, ApplicationError> {
    let now = clock.now();
    let code = generate_numeric_code(entropy)?;
    let id = TwoFactorId::from_uuid(ids.next_uuid());
    let email = {
        let mut uow = factory.begin().await?;
        require_active_account(&mut *uow, principal).await?;
        let account = uow
            .get_account(principal)
            .await?
            .ok_or(ApplicationError::NotFound)?;
        for mut existing in uow.list_two_factors(principal).await? {
            if existing.method() == TwoFactorMethod::Email && existing.removed_at().is_none() {
                if existing.is_active() {
                    // Keep the confirmed factor active until an explicit,
                    // step-up-protected removal instead of downgrading it
                    // before the replacement code is verified.
                    return Err(ApplicationError::Conflict);
                }
                existing.remove(
                    now,
                    TwoFactorPolicy {
                        require_two_factor: false,
                        remaining_confirmed_factors: 0,
                    },
                )?;
                uow.put_two_factor(&existing).await?;
            }
        }
        let encoded = encode_email_code(&code, now);
        let (record, digest) = encrypt_material(cipher, hasher, key_version, encoded.as_bytes())?;
        let enrollment = TwoFactorEnrollment::enroll_with_material(
            id,
            principal,
            TwoFactorMethod::Email,
            record,
            digest,
            key_version,
        );
        uow.put_two_factor(&enrollment).await?;
        uow.commit().await?;
        account.email().as_str().to_owned()
    };
    let _ = mailer
        .send_security_notice(&email, &format!("two-factor enrollment code: {code}"))
        .await;
    Ok(id)
}

/// Sends a fresh one-time code for an active email second factor.
#[allow(clippy::too_many_arguments)]
pub async fn send_email_factor_code(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    entropy: &dyn Entropy,
    mailer: &dyn MailerPort,
    principal: AccountId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let code = generate_numeric_code(entropy)?;
    let email = {
        let mut uow = factory.begin().await?;
        require_active_account(&mut *uow, principal).await?;
        let account = uow
            .get_account(principal)
            .await?
            .ok_or(ApplicationError::NotFound)?;
        let factors = uow.list_two_factors(principal).await?;
        let mut factor = factors
            .into_iter()
            .find(|f| f.method() == TwoFactorMethod::Email && f.is_active())
            .ok_or(ApplicationError::NotFound)?;
        let encoded = encode_email_code(&code, now);
        let (record, digest) =
            encrypt_material(cipher, hasher, factor.key_version(), encoded.as_bytes())?;
        factor.replace_material(record, digest, factor.key_version());
        uow.put_two_factor(&factor).await?;
        uow.commit().await?;
        account.email().as_str().to_owned()
    };
    let _ = mailer
        .send_security_notice(&email, &format!("two-factor login code: {code}"))
        .await;
    Ok(())
}

/// Confirms a pending TOTP or email enrollment after verifying a live code.
pub async fn verify_enrollment(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    principal: AccountId,
    method: TwoFactorMethod,
    proof: &str,
) -> Result<(), ApplicationError> {
    if !matches!(method, TwoFactorMethod::Totp | TwoFactorMethod::Email) {
        return Err(ApplicationError::Forbidden);
    }
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let factors = uow.list_two_factors(principal).await?;
    let mut factor = factors
        .into_iter()
        .find(|f| f.method() == method && f.removed_at().is_none() && !f.is_confirmed())
        .ok_or(ApplicationError::NotFound)?;
    match method {
        TwoFactorMethod::Totp => {
            let (record, digest, key_version) =
                verify_totp_material(cipher, hasher, &factor, proof, now)?;
            factor.replace_material(record, digest, key_version);
        }
        TwoFactorMethod::Email => verify_email_material(cipher, &factor, proof, now)?,
        TwoFactorMethod::WebAuthn | TwoFactorMethod::RecoveryCode => unreachable!(),
    }
    factor.confirm(now)?;
    uow.put_two_factor(&factor).await?;
    uow.record_event(&DomainEvent::TwoFactorEnrolled {
        account_id: principal,
        method,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Verifies a second factor for a pending login session and activates it.
#[allow(clippy::too_many_arguments)]
pub async fn verify_second_factor(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    hasher: &dyn TokenHasher,
    cipher: &dyn FactorCipherPort,
    principal: AccountId,
    session_id: SessionId,
    method: TwoFactorMethod,
    proof: &str,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let mut session = uow
        .get_session(session_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if session.account_id() != principal {
        return Err(ApplicationError::NotFound);
    }
    if session.state() != SessionState::PendingSecondFactor {
        return Err(ApplicationError::Forbidden);
    }
    let factors = uow.list_two_factors(principal).await?;
    let mut factor = factors
        .into_iter()
        .find(|f| f.method() == method && f.is_active())
        .ok_or(ApplicationError::Unauthorized)?;
    let (record, digest, key_version) = match method {
        TwoFactorMethod::Totp => verify_totp_material(cipher, hasher, &factor, proof, now)?,
        TwoFactorMethod::RecoveryCode => verify_recovery_material(cipher, hasher, &factor, proof)?,
        TwoFactorMethod::Email => {
            verify_email_material(cipher, &factor, proof, now)?;
            let (record, digest) = encrypt_material(cipher, hasher, factor.key_version(), b"")?;
            (record, digest, factor.key_version())
        }
        TwoFactorMethod::WebAuthn => {
            return Err(ApplicationError::Forbidden);
        }
    };
    factor.replace_material(record, digest, key_version);
    uow.put_two_factor(&factor).await?;
    let device_id = session.device_id();
    session.activate(now)?;
    uow.put_session(&session).await?;
    uow.record_event(&DomainEvent::LoginSucceeded {
        account_id: principal,
        session_id,
        device_id,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Removes a second-factor enrollment if policy allows, and revokes other sessions.
pub async fn remove_two_factor(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    method: TwoFactorMethod,
    require_two_factor: bool,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, principal).await?;
    let factors = uow.list_two_factors(principal).await?;
    let remaining_confirmed = factors
        .iter()
        .filter(|f| f.method() != method && f.is_active())
        .count();
    let mut target = factors
        .into_iter()
        .find(|f| f.method() == method && f.removed_at().is_none())
        .ok_or(ApplicationError::NotFound)?;
    target.remove(
        now,
        TwoFactorPolicy {
            require_two_factor,
            remaining_confirmed_factors: remaining_confirmed,
        },
    )?;
    uow.put_two_factor(&target).await?;

    // Revoke existing sessions on 2FA removal.
    for mut sess in uow.list_sessions_by_account(principal).await? {
        if sess.state() != SessionState::Revoked {
            sess.revoke();
            uow.put_session(&sess).await?;
        }
    }

    uow.record_event(&DomainEvent::TwoFactorRemoved {
        account_id: principal,
        method,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Enrolls or replaces the recovery OPAQUE credential for `principal`.
pub async fn invite_emergency_access(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    grantor_id: AccountId,
    grantee_id: AccountId,
    wait_period: Seconds,
) -> Result<EmergencyAccessId, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    require_active_account(&mut *uow, grantor_id).await?;
    require_active_account(&mut *uow, grantee_id).await?;
    let id = EmergencyAccessId::from_uuid(ids.next_uuid());
    let grant = EmergencyAccessGrant::invite(id, grantor_id, grantee_id, wait_period, now)?;
    uow.put_emergency_access(&grant).await?;
    uow.commit().await?;
    Ok(id)
}

/// Creates a machine identity with its public keys for an organization.
#[allow(clippy::too_many_arguments)]
pub async fn create_machine_identity(
    factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    principal: AccountId,
    organization_id: OrganizationId,
    name: DisplayName,
    scopes: Vec<TokenScope>,
    agreement_public_key: [u8; 32],
    signing_public_key: [u8; 32],
) -> Result<MachineIdentityId, ApplicationError> {
    require_org_action(
        org_factory,
        principal,
        organization_id,
        OrgAction::ManageSecrets,
    )
    .await?;
    let now = clock.now();
    let id = MachineIdentityId::from_uuid(ids.next_uuid());
    let mut machine = MachineIdentity::register(id, organization_id, name);
    machine.set_scopes(scopes)?;
    machine.set_public_keys(agreement_public_key, signing_public_key)?;
    let mut uow = factory.begin().await?;
    uow.put_machine_identity(&machine).await?;
    uow.record_event(&DomainEvent::OperatorAction {
        action: "create_machine_identity",
        target_account_id: None,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(id)
}

/// Lists machine identities for an organization.
pub async fn list_machine_identities(
    factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    organization_id: OrganizationId,
) -> Result<Vec<MachineIdentity>, ApplicationError> {
    require_org_action(
        org_factory,
        principal,
        organization_id,
        OrgAction::ViewOrganization,
    )
    .await?;
    let mut uow = factory.begin().await?;
    Ok(uow.list_machine_identities(organization_id).await?)
}

/// Lists one page of machine identities for an organization.
pub async fn list_machine_identities_page(
    factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    principal: AccountId,
    organization_id: OrganizationId,
    query: &crate::pagination::ListQuery,
) -> Result<crate::pagination::Page<MachineIdentity>, ApplicationError> {
    require_org_action(
        org_factory,
        principal,
        organization_id,
        OrgAction::ViewOrganization,
    )
    .await?;
    let mut uow = factory.begin().await?;
    Ok(uow
        .list_machine_identities_page(organization_id, query)
        .await?)
}

/// Maximum machine-identity token lifetime (90 days).
pub const MAX_MACHINE_TOKEN_TTL_SECS: u64 = 90 * 86_400;

/// Issues or rotates a machine-identity token, storing only its SHA-256 digest.
#[allow(clippy::too_many_arguments)]
pub async fn issue_machine_token(
    factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    principal: AccountId,
    machine_id: MachineIdentityId,
    ttl: Seconds,
) -> Result<([u8; MACHINE_TOKEN_LEN], kagivault_domain::Timestamp), ApplicationError> {
    if ttl.as_secs() == 0 || ttl.as_secs() > MAX_MACHINE_TOKEN_TTL_SECS {
        return Err(ApplicationError::Forbidden);
    }
    let now = clock.now();
    let expires_at = now
        .checked_add(ttl)
        .ok_or(kagivault_domain::DomainError::TimestampOverflow)?;
    let (raw_token, digest) = mint_token_256(entropy, hasher)?;

    let mut uow = factory.begin().await?;
    let mut machine = uow
        .get_machine_identity(machine_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        machine.organization_id(),
        OrgAction::ManageSecrets,
    )
    .await?;
    machine.issue_token(digest, expires_at)?;
    uow.put_machine_identity(&machine).await?;
    uow.commit().await?;
    Ok((raw_token, expires_at))
}

/// Revokes only the current token, keeping the identity record.
#[allow(clippy::too_many_arguments)]
pub async fn revoke_machine_token(
    factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    machine_id: MachineIdentityId,
) -> Result<(), ApplicationError> {
    let _ = clock;
    let mut uow = factory.begin().await?;
    let mut machine = uow
        .get_machine_identity(machine_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        machine.organization_id(),
        OrgAction::ManageSecrets,
    )
    .await?;
    machine.revoke_token();
    uow.put_machine_identity(&machine).await?;
    uow.commit().await?;
    Ok(())
}

/// Revokes a machine identity and its token.
pub async fn revoke_machine_identity(
    factory: &dyn IdentityUnitOfWorkFactory,
    org_factory: &dyn OrganizationUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
    machine_id: MachineIdentityId,
) -> Result<(), ApplicationError> {
    let mut uow = factory.begin().await?;
    let mut machine = uow
        .get_machine_identity(machine_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    require_org_action(
        org_factory,
        principal,
        machine.organization_id(),
        OrgAction::ManageSecrets,
    )
    .await?;
    machine.revoke(clock.now());
    uow.put_machine_identity(&machine).await?;
    uow.commit().await?;
    Ok(())
}

/// Operator break-glass action to disable or re-enable an account.
pub async fn operator_set_account_enabled(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    target_account_id: AccountId,
    enabled: bool,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let mut account = uow
        .get_account(target_account_id)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if enabled {
        account.enable()?;
    } else {
        account.disable()?;
        for mut sess in uow.list_sessions_by_account(target_account_id).await? {
            if sess.state() != SessionState::Revoked {
                sess.revoke();
                uow.put_session(&sess).await?;
            }
        }
    }
    uow.put_account(&account).await?;
    uow.record_event(&DomainEvent::OperatorAction {
        action: if enabled {
            "enable_account"
        } else {
            "disable_account"
        },
        target_account_id: Some(target_account_id),
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// Requests and completes idempotent account deletion, revoking all sessions.
pub async fn delete_account(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    principal: AccountId,
) -> Result<(), ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let mut account = uow
        .get_account(principal)
        .await?
        .ok_or(ApplicationError::NotFound)?;
    if account.status() != AccountStatus::Deleted {
        account.request_deletion(now)?;
        uow.record_event(&DomainEvent::AccountDeletionRequested {
            account_id: principal,
            now,
        })
        .await?;
    }
    account.complete_deletion(now);
    uow.put_account(&account).await?;
    for mut sess in uow.list_sessions_by_account(principal).await? {
        if sess.state() != SessionState::Revoked {
            sess.revoke();
            uow.put_session(&sess).await?;
        }
    }
    uow.record_event(&DomainEvent::AccountDeleted {
        account_id: principal,
        now,
    })
    .await?;
    uow.commit().await?;
    Ok(())
}

/// SSO/OIDC callback: authenticates account access only (never derives or
/// unlocks user keys) and issues a session.
#[allow(
    clippy::too_many_arguments,
    reason = "use-case boundary receives explicit ports and command inputs"
)]
pub async fn sso_login_callback(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    email: &str,
    device_id: DeviceId,
    policy: SessionPolicy,
) -> Result<IssuedSession, ApplicationError> {
    let now = clock.now();
    let mut uow = factory.begin().await?;
    let account = uow
        .find_account_by_email(email)
        .await?
        .ok_or(ApplicationError::Unauthorized)?;
    if account.status() != AccountStatus::Active {
        return Err(ApplicationError::Forbidden);
    }
    let account_id = account.id();
    let factors = uow.list_two_factors(account_id).await?;
    let requires_two_factor = factors.iter().any(TwoFactorEnrollment::is_active);

    let (raw_token, digest) = mint_token_256(entropy, hasher)?;
    let session_id = SessionId::from_uuid(ids.next_uuid());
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
    uow.commit().await?;

    Ok(IssuedSession {
        session_id,
        raw_token,
        requires_two_factor,
    })
}
