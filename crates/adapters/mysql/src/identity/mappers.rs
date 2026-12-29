//! Row-mapping helpers for mysql Identity persistence.

//! MySQL adapter for `IdentityUnitOfWorkFactory` and `IdentityUnitOfWork`.

use kagivault_application::StoreError;
use kagivault_domain::{
    Account, AccountId, AccountStatus, Device, DeviceId, DeviceKind, DeviceName, DisplayName,
    DomainEvent, Email, EmergencyAccessState, Invitation, InvitationId, MachineIdentity,
    MachineIdentityId, OrganizationId, Seconds, Session, SessionId, SessionState, Timestamp,
    TokenScope, TwoFactorMethod,
};
use time::PrimitiveDateTime;

use crate::{digest_from, timestamp_from, timestamp_value, uuid_from};

#[allow(clippy::too_many_arguments)]
pub(crate) fn account_from_parts(
    id: &[u8],
    email: String,
    pending_email: Option<String>,
    email_verified_at: Option<PrimitiveDateTime>,
    display_name: String,
    status: String,
    created_at: PrimitiveDateTime,
    deletion_requested_at: Option<PrimitiveDateTime>,
    deleted_at: Option<PrimitiveDateTime>,
) -> Result<Account, StoreError> {
    let pending_email = pending_email
        .map(|value| Email::parse(&value).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    let email = Email::parse(&email).map_err(|_| StoreError::Corrupt)?;
    let display_name = DisplayName::parse(&display_name).map_err(|_| StoreError::Corrupt)?;
    Account::restore_full(
        AccountId::from_uuid(uuid_from(id)?),
        email,
        pending_email,
        email_verified_at.map(timestamp_from),
        display_name,
        account_status_from(&status)?,
        timestamp_from(created_at),
        deletion_requested_at.map(timestamp_from),
        deleted_at.map(timestamp_from),
    )
    .map_err(|_| StoreError::Corrupt)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn session_from_parts(
    id: &[u8],
    account_id: &[u8],
    device_id: &[u8],
    state: String,
    issued_at: PrimitiveDateTime,
    last_seen_at: PrimitiveDateTime,
    idle_expires_at: PrimitiveDateTime,
    absolute_expires_at: PrimitiveDateTime,
    idle_ttl: i64,
    token_digest: Option<Vec<u8>>,
    step_up_at: Option<PrimitiveDateTime>,
    rotated_from: Option<Vec<u8>>,
) -> Result<Session, StoreError> {
    Session::restore_full(
        SessionId::from_uuid(uuid_from(id)?),
        AccountId::from_uuid(uuid_from(account_id)?),
        DeviceId::from_uuid(uuid_from(device_id)?),
        session_state_from(&state)?,
        timestamp_from(issued_at),
        timestamp_from(last_seen_at),
        timestamp_from(idle_expires_at),
        timestamp_from(absolute_expires_at),
        Seconds::from_secs(u64::try_from(idle_ttl).map_err(|_| StoreError::Corrupt)?),
        token_digest.as_deref().map(digest_from).transpose()?,
        step_up_at.map(timestamp_from),
        rotated_from
            .as_deref()
            .map(uuid_from)
            .transpose()?
            .map(SessionId::from_uuid),
    )
    .map_err(|_| StoreError::Corrupt)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn device_from_parts(
    id: &[u8],
    account_id: &[u8],
    name: String,
    kind: String,
    first_seen_at: PrimitiveDateTime,
    last_seen_at: PrimitiveDateTime,
    revoked_at: Option<PrimitiveDateTime>,
    client_version: Option<String>,
) -> Result<Device, StoreError> {
    let mut device = Device::restore(
        DeviceId::from_uuid(uuid_from(id)?),
        AccountId::from_uuid(uuid_from(account_id)?),
        DeviceName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        device_kind_from(&kind)?,
        timestamp_from(first_seen_at),
        timestamp_from(last_seen_at),
        revoked_at.map(timestamp_from),
    )
    .map_err(|_| StoreError::Corrupt)?;
    if let Some(version) = client_version {
        device.set_client_version(&version);
    }
    Ok(device)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn invitation_from_parts(
    id: &[u8],
    email: String,
    digest: &[u8],
    created_at: PrimitiveDateTime,
    expires_at: PrimitiveDateTime,
    accepted_at: Option<PrimitiveDateTime>,
    accepted_by: Option<&[u8]>,
    revoked_at: Option<PrimitiveDateTime>,
) -> Result<Invitation, StoreError> {
    Invitation::restore(
        InvitationId::from_uuid(uuid_from(id)?),
        Email::parse(&email).map_err(|_| StoreError::Corrupt)?,
        digest_from(digest)?,
        timestamp_from(created_at),
        timestamp_from(expires_at),
        accepted_at.map(timestamp_from),
        accepted_by
            .map(uuid_from)
            .transpose()?
            .map(AccountId::from_uuid),
        revoked_at.map(timestamp_from),
    )
    .map_err(|_| StoreError::Corrupt)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn machine_from_parts(
    id: &[u8],
    organization_id: &[u8],
    name: String,
    token_digest: Option<&[u8]>,
    token_expires_at: Option<PrimitiveDateTime>,
    scopes: &str,
    last_used_at: Option<PrimitiveDateTime>,
    revoked_at: Option<PrimitiveDateTime>,
) -> Result<MachineIdentity, StoreError> {
    let token = match (token_digest, token_expires_at) {
        (Some(d), Some(exp)) => Some(MachineIdentity::restore_token(
            digest_from(d)?,
            timestamp_from(exp),
        )),
        (None, None) => None,
        _ => return Err(StoreError::Corrupt),
    };
    Ok(MachineIdentity::restore(
        MachineIdentityId::from_uuid(uuid_from(id)?),
        OrganizationId::from_uuid(uuid_from(organization_id)?),
        DisplayName::parse(&name).map_err(|_| StoreError::Corrupt)?,
        token,
        decode_scopes(scopes)?,
        last_used_at.map(timestamp_from),
        revoked_at.map(timestamp_from),
    ))
}

pub(crate) fn account_status_code(status: AccountStatus) -> &'static str {
    match status {
        AccountStatus::PendingVerification => "pending_verification",
        AccountStatus::Active => "active",
        AccountStatus::Disabled => "disabled",
        AccountStatus::Deleted => "deleted",
    }
}

pub(crate) fn account_status_from(code: &str) -> Result<AccountStatus, StoreError> {
    match code {
        "pending_verification" => Ok(AccountStatus::PendingVerification),
        "active" => Ok(AccountStatus::Active),
        "disabled" => Ok(AccountStatus::Disabled),
        "deleted" => Ok(AccountStatus::Deleted),
        _ => Err(StoreError::Corrupt),
    }
}

pub(crate) fn session_state_code(state: SessionState) -> &'static str {
    match state {
        SessionState::PendingSecondFactor => "pending_second_factor",
        SessionState::Active => "active",
        SessionState::Revoked => "revoked",
    }
}

pub(crate) fn session_state_from(code: &str) -> Result<SessionState, StoreError> {
    match code {
        "pending_second_factor" => Ok(SessionState::PendingSecondFactor),
        "active" => Ok(SessionState::Active),
        "revoked" => Ok(SessionState::Revoked),
        _ => Err(StoreError::Corrupt),
    }
}

pub(crate) fn device_kind_code(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Web => "web",
        DeviceKind::Extension => "extension",
        DeviceKind::Cli => "cli",
        DeviceKind::Mobile => "mobile",
        DeviceKind::Other => "other",
    }
}

pub(crate) fn device_kind_from(code: &str) -> Result<DeviceKind, StoreError> {
    match code {
        "web" => Ok(DeviceKind::Web),
        "extension" => Ok(DeviceKind::Extension),
        "cli" => Ok(DeviceKind::Cli),
        "mobile" => Ok(DeviceKind::Mobile),
        "other" => Ok(DeviceKind::Other),
        _ => Err(StoreError::Corrupt),
    }
}

pub(crate) fn two_factor_method_code(method: TwoFactorMethod) -> &'static str {
    match method {
        TwoFactorMethod::Totp => "totp",
        TwoFactorMethod::Email => "email",
        TwoFactorMethod::WebAuthn => "webauthn",
        TwoFactorMethod::RecoveryCode => "recovery_code",
    }
}

pub(crate) fn two_factor_method_from(code: &str) -> Result<TwoFactorMethod, StoreError> {
    match code {
        "totp" => Ok(TwoFactorMethod::Totp),
        "email" => Ok(TwoFactorMethod::Email),
        "webauthn" => Ok(TwoFactorMethod::WebAuthn),
        "recovery_code" => Ok(TwoFactorMethod::RecoveryCode),
        _ => Err(StoreError::Corrupt),
    }
}

pub(crate) fn encode_scopes(scopes: &[TokenScope]) -> String {
    scopes
        .iter()
        .map(|s| match s {
            TokenScope::ReadSecrets => "read_secrets",
            TokenScope::WriteSecrets => "write_secrets",
            TokenScope::ManageTokens => "manage_tokens",
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn decode_scopes(raw: &str) -> Result<Vec<TokenScope>, StoreError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',')
        .map(|s| match s {
            "read_secrets" => Ok(TokenScope::ReadSecrets),
            "write_secrets" => Ok(TokenScope::WriteSecrets),
            "manage_tokens" => Ok(TokenScope::ManageTokens),
            _ => Err(StoreError::Corrupt),
        })
        .collect()
}

type EaStateParts = (
    &'static str,
    Option<PrimitiveDateTime>,
    Option<PrimitiveDateTime>,
    Option<PrimitiveDateTime>,
);

pub(crate) fn ea_state_parts(state: EmergencyAccessState) -> Result<EaStateParts, StoreError> {
    match state {
        EmergencyAccessState::Invited => Ok(("invited", None, None, None)),
        EmergencyAccessState::Confirmed => Ok(("confirmed", None, None, None)),
        EmergencyAccessState::RecoveryInitiated {
            initiated_at,
            release_at,
        } => Ok((
            "recovery_initiated",
            Some(timestamp_value(initiated_at)?),
            Some(timestamp_value(release_at)?),
            None,
        )),
        EmergencyAccessState::Approved { approved_at } => {
            Ok(("approved", None, None, Some(timestamp_value(approved_at)?)))
        }
        EmergencyAccessState::Rejected => Ok(("rejected", None, None, None)),
        EmergencyAccessState::Revoked => Ok(("revoked", None, None, None)),
    }
}

pub(crate) fn ea_state_from(
    code: &str,
    initiated_at: Option<PrimitiveDateTime>,
    release_at: Option<PrimitiveDateTime>,
    approved_at: Option<PrimitiveDateTime>,
) -> Result<EmergencyAccessState, StoreError> {
    match code {
        "invited" => Ok(EmergencyAccessState::Invited),
        "confirmed" => Ok(EmergencyAccessState::Confirmed),
        "recovery_initiated" => Ok(EmergencyAccessState::RecoveryInitiated {
            initiated_at: initiated_at
                .map(timestamp_from)
                .ok_or(StoreError::Corrupt)?,
            release_at: release_at.map(timestamp_from).ok_or(StoreError::Corrupt)?,
        }),
        "approved" => Ok(EmergencyAccessState::Approved {
            approved_at: approved_at.map(timestamp_from).ok_or(StoreError::Corrupt)?,
        }),
        "rejected" => Ok(EmergencyAccessState::Rejected),
        "revoked" => Ok(EmergencyAccessState::Revoked),
        _ => Err(StoreError::Corrupt),
    }
}

pub(crate) fn event_parts(
    event: &DomainEvent,
) -> (&'static str, Option<AccountId>, String, Timestamp) {
    match event {
        DomainEvent::AccountRegistered { account_id, now } => {
            ("account_registered", Some(*account_id), String::new(), *now)
        }
        DomainEvent::EmailVerified { account_id, now } => {
            ("email_verified", Some(*account_id), String::new(), *now)
        }
        DomainEvent::LoginSucceeded {
            account_id,
            session_id,
            device_id,
            now,
        } => (
            "login_succeeded",
            Some(*account_id),
            format!(
                "session={} device={}",
                session_id.as_uuid(),
                device_id.as_uuid()
            ),
            *now,
        ),
        DomainEvent::LoginFailed { account_id, now } => {
            ("login_failed", Some(*account_id), String::new(), *now)
        }
        DomainEvent::SessionIssued {
            account_id,
            session_id,
            device_id,
            now,
        } => (
            "session_issued",
            Some(*account_id),
            format!(
                "session={} device={}",
                session_id.as_uuid(),
                device_id.as_uuid()
            ),
            *now,
        ),
        DomainEvent::SessionRevoked {
            account_id,
            session_id,
            now,
        } => (
            "session_revoked",
            Some(*account_id),
            format!("session={}", session_id.as_uuid()),
            *now,
        ),
        DomainEvent::SessionRotated {
            account_id,
            old_session_id,
            new_session_id,
            now,
        } => (
            "session_rotated",
            Some(*account_id),
            format!(
                "old={} new={}",
                old_session_id.as_uuid(),
                new_session_id.as_uuid()
            ),
            *now,
        ),
        DomainEvent::TwoFactorEnrolled {
            account_id,
            method,
            now,
        } => (
            "two_factor_enrolled",
            Some(*account_id),
            two_factor_method_code(*method).to_owned(),
            *now,
        ),
        DomainEvent::TwoFactorRemoved {
            account_id,
            method,
            now,
        } => (
            "two_factor_removed",
            Some(*account_id),
            two_factor_method_code(*method).to_owned(),
            *now,
        ),
        DomainEvent::RecoveryUsed {
            account_id,
            recovery_id,
            now,
        } => (
            "recovery_used",
            Some(*account_id),
            format!("recovery={}", recovery_id.as_uuid()),
            *now,
        ),
        DomainEvent::OperatorAction {
            action,
            target_account_id,
            now,
        } => (
            "operator_action",
            *target_account_id,
            (*action).to_owned(),
            *now,
        ),
        DomainEvent::InvitationConsumed {
            invitation_id,
            account_id,
            now,
        } => (
            "invitation_consumed",
            Some(*account_id),
            format!("invitation={}", invitation_id.as_uuid()),
            *now,
        ),
        DomainEvent::AccountDeletionRequested { account_id, now } => (
            "account_deletion_requested",
            Some(*account_id),
            String::new(),
            *now,
        ),
        DomainEvent::AccountDeleted { account_id, now } => {
            ("account_deleted", Some(*account_id), String::new(), *now)
        }
    }
}
