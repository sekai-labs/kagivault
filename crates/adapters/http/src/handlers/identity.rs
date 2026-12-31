//! Axum `/api/v1/auth/*`, session, 2FA, recovery, and SSO handlers.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::identity::{
    create_machine_identity, enroll_email_factor, enroll_recovery_codes, enroll_totp_factor,
    issue_email_verification_token, issue_machine_token, list_machine_identities, login_finish,
    login_start, recovery_login_start, refresh_session, register_finish_with_key_bundle,
    register_start, remove_two_factor, revoke_machine_identity, revoke_machine_token,
    revoke_session, send_email_factor_code, use_recovery, verify_email_with_token,
    verify_enrollment, verify_second_factor,
};
use kagivault_application::ports::FactorCipherPort;
use kagivault_domain::AccountStatus;
use kagivault_domain::{
    DeviceId, DeviceName, DisplayName, Email, MachineIdentityId, OrganizationId, Seconds,
    SessionId, SessionState, TokenScope, TwoFactorMethod,
};
use kagivault_protocol::ErrorCode;
use kagivault_protocol::auth::{
    EmailVerificationRequest, KDF_PROFILE_V1, KdfProfile, LoginFinishRequest, LoginStartRequest,
    LoginStartResponse, MachineIdentityCreateRequest, MachineIdentityDto,
    MachineIdentityListResponse, MachineTokenIssueRequest, MachineTokenIssueResponse,
    RecoveryFinishRequest, RecoveryStartRequest, RegistrationFinishRequest,
    RegistrationFinishResponse, RegistrationStartRequest, RegistrationStartResponse,
    ResendVerificationRequest, SessionInfoResponse, SessionListResponse, SessionRefreshResponse,
    SessionRevokeRequest, SessionSummary, SsoCallbackRequest, SsoStartResponse,
    TwoFactorEmailSendRequest, TwoFactorEnrollResponse, TwoFactorEnrollStartRequest,
    TwoFactorMethodDto, TwoFactorRemoveRequest, TwoFactorStatusResponse, TwoFactorVerifyRequest,
};
use kagivault_protocol::{
    CRYPTO_SUITE, OpaqueMessage, PROTOCOL_VERSION, Salt, SecretString, VersionResponse,
};

use crate::AppState;
use crate::auth::{
    api_error, authenticate_request, authenticate_request_allow_pending, build_session_response,
    clear_session_cookie, header_email, map_app_err, map_device_kind, map_two_factor_method,
};
use crate::handshake::{self, PendingHandshake, PendingRegistration};
use crate::json::ApiJson;
use uuid::Uuid;

fn factor_key_version(state: &AppState) -> u32 {
    let _ = state;
    1
}

fn reverse_two_factor_method(method: TwoFactorMethod) -> TwoFactorMethodDto {
    match method {
        TwoFactorMethod::Totp => TwoFactorMethodDto::Totp,
        TwoFactorMethod::Email => TwoFactorMethodDto::Email,
        TwoFactorMethod::WebAuthn => TwoFactorMethodDto::Webauthn,
        TwoFactorMethod::RecoveryCode => TwoFactorMethodDto::RecoveryCode,
    }
}

pub(crate) async fn get_version() -> Json<VersionResponse> {
    Json(VersionResponse {
        protocol_version: PROTOCOL_VERSION,
        crypto_suite: CRYPTO_SUITE,
    })
}

pub(crate) async fn post_register_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RegistrationStartRequest>,
) -> Result<Json<RegistrationStartResponse>, Response> {
    let email_str = header_email(&headers).ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            state.ids.next_uuid(),
        )
    })?;
    let email =
        Email::parse(email_str).map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let out = register_start(
        &*state.uow_factory,
        &*state.clock,
        &*state.ids,
        &*state.hasher,
        &*state.opaque,
        &email,
        state.invite_only,
        Some(req.invitation_token.as_str().as_bytes()),
        req.credential_request.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let now = state.clock.now();
    let stored = state
        .pending_registrations
        .lock()
        .ok()
        .is_some_and(|mut map| {
            handshake::insert_registration(
                &mut map,
                email.as_str().to_owned(),
                PendingRegistration::new(out.account_id, now),
                now,
            )
        });
    if !stored {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Unavailable,
            state.ids.next_uuid(),
        ));
    }

    Ok(Json(RegistrationStartResponse {
        credential_response: OpaqueMessage::new(out.opaque_response),
    }))
}

pub(crate) async fn post_register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RegistrationFinishRequest>,
) -> Result<Json<RegistrationFinishResponse>, Response> {
    let email_str = header_email(&headers).ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            state.ids.next_uuid(),
        )
    })?;
    let email =
        Email::parse(email_str).map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let display_name = DisplayName::parse(
        headers
            .get("x-kagivault-display-name")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("User"),
    )
    .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;

    let account_id = state
        .pending_registrations
        .lock()
        .ok()
        .and_then(|mut m| handshake::take_registration(&mut m, email.as_str(), state.clock.now()))
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;

    let invite_token = headers
        .get("x-kagivault-invite-token")
        .and_then(|v| v.to_str().ok())
        .map(str::as_bytes);

    let verifier = state
        .key_verifier
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let id = register_finish_with_key_bundle(
        &*state.uow_factory,
        &*state.clock,
        &*state.ids,
        &*state.hasher,
        &*state.opaque,
        &**verifier,
        account_id,
        email.clone(),
        display_name,
        state.invite_only,
        invite_token,
        req.credential_record.as_bytes(),
        req.account_salt.map(|s| *s.as_bytes()),
        *req.key_bundle.agreement_public_key.as_bytes(),
        *req.key_bundle.signing_public_key.as_bytes(),
        *req.key_bundle.signature.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let token = issue_email_verification_token(&*state.factor_cipher, id, state.clock.now())
        .map_err(|e| map_app_err(&state, e))?;
    let _ = state.mailer.send_verification(email.as_str(), &token).await;

    Ok(Json(RegistrationFinishResponse {
        account_id: id.as_uuid(),
    }))
}

pub(crate) async fn post_verify_email(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<EmailVerificationRequest>,
) -> Result<StatusCode, Response> {
    let now = state.clock.now();
    let allowed = state
        .rate_limiter
        .check_and_record("verify-email", 30, Seconds::from_secs(300), now)
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
    verify_email_with_token(
        &*state.uow_factory,
        &*state.clock,
        &*state.factor_cipher,
        req.token.as_str(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_resend_verification(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<ResendVerificationRequest>,
) -> Result<StatusCode, Response> {
    let email = Email::parse(req.email.trim())
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let now = state.clock.now();
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("resend-verification:{}", email.as_str()),
            5,
            Seconds::from_secs(900),
            now,
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if let Some(account) = uow
        .find_account_by_email(email.as_str())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        && account.status() == AccountStatus::PendingVerification
    {
        let token =
            issue_email_verification_token(&*state.factor_cipher, account.id(), state.clock.now())
                .map_err(|e| map_app_err(&state, e))?;
        let _ = state.mailer.send_verification(email.as_str(), &token).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KdfSaltRequest {
    email: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KdfSaltResponse {
    account_salt: Salt,
    kdf_profile: KdfProfile,
}

pub(crate) async fn post_kdf_salt(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<KdfSaltRequest>,
) -> Result<Json<KdfSaltResponse>, Response> {
    let now = state.clock.now();
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("kdf-salt:{}", req.email),
            20,
            Seconds::from_secs(60),
            now,
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let mut salt = [0u8; 16];
    if let Some(acct) = uow
        .find_account_by_email(&req.email)
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        && let Some(cred) = uow
            .get_credential_by_account(acct.id())
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
    {
        salt = cred.kdf_salt();
    }
    Ok(Json(KdfSaltResponse {
        account_salt: Salt::new(salt),
        kdf_profile: KdfProfile {
            version: KDF_PROFILE_V1,
        },
    }))
}

pub(crate) async fn post_login_start(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, Response> {
    let out = login_start(
        &*state.uow_factory,
        &*state.clock,
        &*state.rate_limiter,
        &*state.opaque,
        &req.email,
        &format!("login:{}", req.email),
        req.credential_request.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let now = state.clock.now();
    let stored = state.pending_logins.lock().ok().is_some_and(|mut map| {
        handshake::insert_login(
            &mut map,
            req.email,
            PendingHandshake::new(out.account_id, out.opaque_state, now),
            now,
        )
    });
    if !stored {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Unavailable,
            state.ids.next_uuid(),
        ));
    }

    Ok(Json(LoginStartResponse {
        credential_response: OpaqueMessage::new(out.opaque_response),
        account_salt: Salt::new(out.account_salt),
        kdf_profile: KdfProfile {
            version: KDF_PROFILE_V1,
        },
    }))
}

pub(crate) async fn post_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<LoginFinishRequest>,
) -> Result<Response, Response> {
    let email = header_email(&headers).unwrap_or("");
    let pending = take_pending(&state, email, false)?;

    let account_id = pending
        .account_id
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;
    let device_name = DeviceName::parse(&req.device.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let device_kind = map_device_kind(req.device.kind);
    let device = kagivault_domain::Device::register(
        DeviceId::from_uuid(state.ids.next_uuid()),
        account_id,
        device_name,
        device_kind,
        state.clock.now(),
    );

    let issued = login_finish(
        &*state.uow_factory,
        &*state.clock,
        &*state.ids,
        &*state.entropy,
        &*state.hasher,
        &*state.opaque,
        device,
        state.session_policy,
        &pending.opaque_state,
        req.credential_finalization.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    Ok(build_session_response(&state, &headers, issued))
}

fn take_pending(state: &AppState, key: &str, recovery: bool) -> Result<PendingHandshake, Response> {
    let map_key = if recovery {
        format!("recovery:{key}")
    } else {
        key.to_owned()
    };
    state
        .pending_logins
        .lock()
        .ok()
        .and_then(|mut m| handshake::take_login(&mut m, &map_key, state.clock.now()))
        .ok_or_else(|| map_app_err(state, ApplicationError::Unauthorized))
}

pub(crate) async fn get_session_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionInfoResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let account = uow
        .get_account(auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;
    Ok(Json(SessionInfoResponse {
        session_id: auth.session.id().as_uuid(),
        email: account.email().as_str().to_owned(),
        csrf_token: auth.csrf_token(&state).map(SecretString::new),
    }))
}

pub(crate) async fn post_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let auth = authenticate_request_allow_pending(&state, &headers, true).await?;
    revoke_session(
        &*state.uow_factory,
        auth.session.account_id(),
        auth.session.id(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, clear_session_cookie(state.dev_mode));
    Ok(resp)
}

pub(crate) async fn get_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let sessions = uow
        .list_sessions_by_account(auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let current = auth.session.id();
    Ok(Json(SessionListResponse {
        sessions: sessions
            .into_iter()
            .map(|s| SessionSummary {
                session_id: s.id().as_uuid(),
                state: s.state().as_str().to_owned(),
                created_at: s.issued_at().as_secs(),
                last_seen_at: s.last_seen_at().as_secs(),
                idle_expires_at: s.idle_expires_at().as_secs(),
                absolute_expires_at: s.absolute_expires_at().as_secs(),
                current: s.id() == current,
            })
            .collect(),
    }))
}

pub(crate) async fn post_session_refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionRefreshResponse>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    refresh_session(
        &*state.uow_factory,
        &*state.clock,
        auth.session.account_id(),
        auth.session.id(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let updated = uow
        .get_session(auth.session.id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;

    Ok(Json(SessionRefreshResponse {
        session_id: updated.id().as_uuid(),
        idle_expires_at: updated.idle_expires_at().as_secs(),
        absolute_expires_at: updated.absolute_expires_at().as_secs(),
    }))
}

pub(crate) async fn post_session_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SessionRevokeRequest>,
) -> Result<Response, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    revoke_session(
        &*state.uow_factory,
        auth.session.account_id(),
        SessionId::from_uuid(req.session_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if req.session_id == auth.session.id().as_uuid() {
        resp.headers_mut()
            .insert(SET_COOKIE, clear_session_cookie(state.dev_mode));
    }
    Ok(resp)
}

pub(crate) async fn get_two_factor_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TwoFactorStatusResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let active_methods = uow
        .list_two_factors(auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .into_iter()
        .filter(|f| f.is_active())
        .map(|f| reverse_two_factor_method(f.method()))
        .collect();
    Ok(Json(TwoFactorStatusResponse { active_methods }))
}

pub(crate) async fn post_two_factor_enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TwoFactorEnrollStartRequest>,
) -> Result<Json<TwoFactorEnrollResponse>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let account_id = auth.session.account_id();
    let key_version = factor_key_version(&state);
    match req.method {
        TwoFactorMethodDto::Totp => {
            let (_, secret) = enroll_totp_factor(
                &*state.uow_factory,
                &*state.clock,
                &*state.ids,
                &*state.hasher,
                &*state.factor_cipher,
                &*state.entropy,
                account_id,
                key_version,
            )
            .await
            .map_err(|e| map_app_err(&state, e))?;
            let mut uow = state
                .uow_factory
                .begin()
                .await
                .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
            let email = uow
                .get_account(account_id)
                .await
                .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
                .map(|a| a.email().as_str().to_owned())
                .unwrap_or_default();
            let base32 = kagivault_application::identity::totp::base32_encode(&secret);
            let label = urlencode(&email);
            let otpauth = format!(
                "otpauth://totp/Kagivault:{label}?secret={base32}&issuer=Kagivault&algorithm=SHA1&digits=6&period=30"
            );
            Ok(Json(TwoFactorEnrollResponse {
                method: TwoFactorMethodDto::Totp,
                secret: Some(SecretString::new(base32)),
                otpauth_uri: Some(otpauth),
                recovery_codes: Vec::new(),
            }))
        }
        TwoFactorMethodDto::RecoveryCode => {
            let (_, codes) = enroll_recovery_codes(
                &*state.uow_factory,
                &*state.clock,
                &*state.ids,
                &*state.hasher,
                &*state.factor_cipher,
                &*state.entropy,
                account_id,
                key_version,
            )
            .await
            .map_err(|e| map_app_err(&state, e))?;
            Ok(Json(TwoFactorEnrollResponse {
                method: TwoFactorMethodDto::RecoveryCode,
                secret: None,
                otpauth_uri: None,
                recovery_codes: codes.into_iter().map(SecretString::new).collect(),
            }))
        }
        TwoFactorMethodDto::Email => {
            enroll_email_factor(
                &*state.uow_factory,
                &*state.clock,
                &*state.ids,
                &*state.hasher,
                &*state.factor_cipher,
                &*state.entropy,
                &*state.mailer,
                account_id,
                key_version,
            )
            .await
            .map_err(|e| map_app_err(&state, e))?;
            Ok(Json(TwoFactorEnrollResponse {
                method: TwoFactorMethodDto::Email,
                secret: None,
                otpauth_uri: None,
                recovery_codes: Vec::new(),
            }))
        }
        TwoFactorMethodDto::Webauthn => Err(map_app_err(&state, ApplicationError::Forbidden)),
    }
}

/// Sends a fresh email second-factor code for a pending login session.
pub(crate) async fn post_two_factor_email_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TwoFactorEmailSendRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request_allow_pending(&state, &headers, true).await?;
    if auth.session.state() != SessionState::PendingSecondFactor
        || auth.session.id().as_uuid() != req.session_id
    {
        return Err(map_app_err(&state, ApplicationError::Forbidden));
    }
    let now = state.clock.now();
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("2fa-email:{}", auth.session.account_id().as_uuid()),
            5,
            Seconds::from_secs(300),
            now,
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
    send_email_factor_code(
        &*state.uow_factory,
        &*state.clock,
        &*state.hasher,
        &*state.factor_cipher,
        &*state.entropy,
        &*state.mailer,
        auth.session.account_id(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a second-factor enrollment and revokes existing sessions.
pub(crate) async fn post_two_factor_remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TwoFactorRemoveRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    remove_two_factor(
        &*state.uow_factory,
        &*state.clock,
        auth.session.account_id(),
        map_two_factor_method(req.method),
        false,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

fn parse_scope(raw: &str, state: &AppState) -> Result<TokenScope, Response> {
    match raw {
        "read_secrets" => Ok(TokenScope::ReadSecrets),
        "write_secrets" => Ok(TokenScope::WriteSecrets),
        "manage_tokens" => Ok(TokenScope::ManageTokens),
        _ => Err(api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            state.ids.next_uuid(),
        )),
    }
}

fn scope_name(scope: TokenScope) -> &'static str {
    match scope {
        TokenScope::ReadSecrets => "read_secrets",
        TokenScope::WriteSecrets => "write_secrets",
        TokenScope::ManageTokens => "manage_tokens",
    }
}

fn machine_dto(machine: &kagivault_domain::MachineIdentity) -> MachineIdentityDto {
    MachineIdentityDto {
        id: machine.id().as_uuid(),
        organization_id: machine.organization_id().as_uuid(),
        name: machine.name().as_str().to_owned(),
        scopes: machine
            .scopes()
            .iter()
            .map(|s| scope_name(*s).to_owned())
            .collect(),
        has_token: machine.token().is_some(),
        token_expires_at: machine.token().map(|t| t.expires_at().as_secs()),
        last_used_at: machine.last_used_at().map(|t| t.as_secs()),
        revoked_at: machine.revoked_at().map(|t| t.as_secs()),
        agreement_public_key: machine
            .agreement_public_key()
            .map(kagivault_protocol::PublicKey::new),
        signing_public_key: machine
            .signing_public_key()
            .map(kagivault_protocol::PublicKey::new),
    }
}

pub(crate) async fn post_create_machine(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    ApiJson(req): ApiJson<MachineIdentityCreateRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    if req.organization_id != org_id {
        return Err(map_app_err(&state, ApplicationError::NotFound));
    }
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let mut scopes = Vec::with_capacity(req.scopes.len());
    for raw in &req.scopes {
        scopes.push(parse_scope(raw, &state)?);
    }
    let id = create_machine_identity(
        &*state.uow_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        name,
        scopes,
        *req.agreement_public_key.as_bytes(),
        *req.signing_public_key.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn get_machines(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Json<MachineIdentityListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let machines = list_machine_identities(
        &*state.uow_factory,
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(MachineIdentityListResponse {
        machines: machines.iter().map(machine_dto).collect(),
    }))
}

pub(crate) async fn post_issue_machine_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(machine_id): Path<Uuid>,
    ApiJson(req): ApiJson<MachineTokenIssueRequest>,
) -> Result<Json<MachineTokenIssueResponse>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let (raw, expires_at) = issue_machine_token(
        &*state.uow_factory,
        &**org_factory,
        &*state.clock,
        &*state.entropy,
        &*state.hasher,
        auth.session.account_id(),
        MachineIdentityId::from_uuid(machine_id),
        Seconds::from_secs(req.ttl_seconds),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(MachineTokenIssueResponse {
        machine_id,
        bearer_token: SecretString::new(STANDARD.encode(raw)),
        expires_at: expires_at.as_secs(),
    }))
}

pub(crate) async fn delete_machine_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(machine_id): Path<Uuid>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    revoke_machine_token(
        &*state.uow_factory,
        &**org_factory,
        &*state.clock,
        auth.session.account_id(),
        MachineIdentityId::from_uuid(machine_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_machine(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(machine_id): Path<Uuid>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    revoke_machine_identity(
        &*state.uow_factory,
        &**org_factory,
        &*state.clock,
        auth.session.account_id(),
        MachineIdentityId::from_uuid(machine_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

fn urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) async fn post_two_factor_enroll_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TwoFactorVerifyRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let method = map_two_factor_method(req.method);
    verify_enrollment(
        &*state.uow_factory,
        &*state.clock,
        &*state.hasher,
        &*state.factor_cipher,
        auth.session.account_id(),
        method,
        req.proof.as_str(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_two_factor_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TwoFactorVerifyRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request_allow_pending(&state, &headers, true).await?;
    let method = map_two_factor_method(req.method);
    let target_session = SessionId::from_uuid(req.session_id);

    if auth.session.state() == SessionState::PendingSecondFactor {
        if target_session != auth.session.id() {
            return Err(map_app_err(&state, ApplicationError::Forbidden));
        }
        verify_second_factor(
            &*state.uow_factory,
            &*state.clock,
            &*state.hasher,
            &*state.factor_cipher,
            auth.session.account_id(),
            auth.session.id(),
            method,
            req.proof.as_str(),
        )
        .await
        .map_err(|e| map_app_err(&state, e))?;
    } else {
        verify_enrollment(
            &*state.uow_factory,
            &*state.clock,
            &*state.hasher,
            &*state.factor_cipher,
            auth.session.account_id(),
            method,
            req.proof.as_str(),
        )
        .await
        .map_err(|e| map_app_err(&state, e))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_recovery_start(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RecoveryStartRequest>,
) -> Result<Json<LoginStartResponse>, Response> {
    let out = recovery_login_start(
        &*state.uow_factory,
        &*state.clock,
        &*state.rate_limiter,
        &*state.opaque,
        &req.email,
        &format!("recovery:{}", req.email),
        req.credential_request.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let now = state.clock.now();
    let stored = state.pending_logins.lock().ok().is_some_and(|mut map| {
        handshake::insert_login(
            &mut map,
            format!("recovery:{}", req.email),
            PendingHandshake::new(out.account_id, out.opaque_state, now),
            now,
        )
    });
    if !stored {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Unavailable,
            state.ids.next_uuid(),
        ));
    }

    Ok(Json(LoginStartResponse {
        credential_response: OpaqueMessage::new(out.opaque_response),
        account_salt: Salt::new(out.account_salt),
        kdf_profile: KdfProfile {
            version: KDF_PROFILE_V1,
        },
    }))
}

pub(crate) async fn post_recovery_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RecoveryFinishRequest>,
) -> Result<StatusCode, Response> {
    let email = header_email(&headers).unwrap_or("");
    let pending = take_pending(&state, email, true)?;
    let account_id = pending
        .account_id
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;

    use_recovery(
        &*state.uow_factory,
        &*state.clock,
        &*state.opaque,
        account_id,
        &pending.opaque_state,
        req.credential_finalization.as_bytes(),
        req.new_credential_record.as_bytes(),
        req.replacement_recovery_record
            .as_ref()
            .map(OpaqueMessage::as_bytes),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    Ok(StatusCode::NO_CONTENT)
}

/// SSO/OIDC is disabled until provider assertion verification exists.
pub(crate) async fn post_sso_start(State(state): State<AppState>) -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        state.ids.next_uuid(),
    )
}

/// SSO/OIDC is disabled until provider assertion verification exists.
pub(crate) async fn post_sso_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(_req): ApiJson<SsoCallbackRequest>,
) -> Response {
    let _ = headers;
    api_error(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        state.ids.next_uuid(),
    )
}

// Retain the unused import path for future reference without exposing it.
#[allow(dead_code)]
fn _assert_cipher_port(_: &dyn FactorCipherPort) {}

#[allow(dead_code)]
fn _keep_sso_start(_: SsoStartResponse) {}
