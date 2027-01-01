//! Axum `/api/v1/auth/*`, session, 2FA, recovery, and SSO handlers.

use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::identity::{
    create_machine_identity, enroll_email_factor, enroll_recovery_codes, enroll_totp_factor,
    issue_email_verification_token, issue_machine_token, list_machine_identities_page,
    login_finish, login_start, recovery_login_start, refresh_session,
    register_finish_with_key_bundle, register_start, remove_two_factor, revoke_machine_identity,
    revoke_machine_token, revoke_session, send_email_factor_code, use_recovery,
    verify_email_with_token, verify_enrollment, verify_second_factor,
};
use kagivault_application::ports::FactorCipherPort;
use kagivault_domain::AccountStatus;
use kagivault_domain::{
    DeviceId, DeviceName, DisplayName, Email, MachineIdentityId, OrganizationId, PolicyKind,
    Seconds, SessionId, SessionState, TokenScope, TwoFactorMethod,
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
use crate::handlers::list::{ListParams, list_query};
use crate::handshake::{self, PendingHandshake, PendingRegistration};
use crate::json::ApiJson;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use uuid::Uuid;

pub(crate) struct ClientAddr(Option<IpAddr>);

impl FromRequestParts<AppState> for ClientAddr {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        Ok(Self(resolve_client_ip(
            peer,
            &state.trusted_proxies,
            &parts.headers,
        )))
    }
}

/// Resolves the client IP used for rate limiting and login handshake binding.
///
/// `X-Forwarded-For` is only consulted when the direct peer is a configured
/// trusted proxy. The rightmost address that is not itself a trusted proxy is
/// treated as the client, which prevents untrusted clients from spoofing the
/// header and stops proxy chains from collapsing all clients into one bucket.
fn resolve_client_ip(
    peer: Option<IpAddr>,
    trusted_proxies: &[ipnet::IpNet],
    headers: &HeaderMap,
) -> Option<IpAddr> {
    let peer = peer?;
    if trusted_proxies.is_empty() || !trusted_proxies.iter().any(|net| net.contains(&peer)) {
        return Some(peer);
    }
    let Some(value) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    else {
        return Some(peer);
    };
    let mut leftmost = None;
    for entry in value.rsplit(',') {
        match entry.trim().parse::<IpAddr>() {
            Ok(ip) => {
                leftmost = Some(ip);
                if trusted_proxies.iter().any(|net| net.contains(&ip)) {
                    continue;
                }
                return Some(ip);
            }
            Err(_) => return Some(peer),
        }
    }
    // Every forwarded address fell inside a trusted CIDR (e.g. a LAN or VPN
    // client). The header still identifies the client, so return the leftmost
    // valid entry instead of collapsing everyone onto the proxy peer IP.
    Some(leftmost.unwrap_or(peer))
}

fn client_key(addr: &ClientAddr) -> String {
    match addr.0 {
        Some(ip) => format!("ip:{ip}"),
        None => "ip:unknown".to_owned(),
    }
}

fn pending_key(addr: &ClientAddr, email: &str, recovery: bool) -> String {
    let base = format!("{}:{}", client_key(addr), email);
    if recovery {
        format!("recovery:{base}")
    } else {
        base
    }
}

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

pub(crate) async fn get_version() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
            axum::http::HeaderValue::from_static("*"),
        )],
        Json(VersionResponse {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite: CRYPTO_SUITE,
        }),
    )
        .into_response()
}

pub(crate) async fn post_register_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    addr: ClientAddr,
    ApiJson(req): ApiJson<RegistrationStartRequest>,
) -> Result<Json<RegistrationStartResponse>, Response> {
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("register-start:{}", client_key(&addr)),
            30,
            Seconds::from_secs(60),
            state.clock.now(),
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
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
    let digest = state.hasher.sha256(req.token.as_str().as_bytes());
    let key = format!("verify-email:{}", STANDARD.encode(digest.as_bytes()));
    let allowed = state
        .rate_limiter
        .check_and_record(&key, 30, Seconds::from_secs(300), now)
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
    let mut found = false;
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
        found = true;
    }
    if !found {
        let mut buf = Vec::with_capacity(5 + 32 + req.email.len());
        buf.extend_from_slice(b"salt:");
        buf.extend_from_slice(&state.salt_pepper);
        buf.extend_from_slice(req.email.as_bytes());
        let digest = state.hasher.sha256(&buf);
        salt.copy_from_slice(&digest.as_bytes()[..16]);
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
    addr: ClientAddr,
    ApiJson(req): ApiJson<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, Response> {
    let key = client_key(&addr);
    let out = login_start(
        &*state.uow_factory,
        &*state.clock,
        &*state.rate_limiter,
        &*state.opaque,
        &req.email,
        &format!("login-start:{key}"),
        req.credential_request.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let now = state.clock.now();
    let stored = state.pending_logins.lock().ok().is_some_and(|mut map| {
        handshake::insert_login(
            &mut map,
            pending_key(&addr, &req.email, false),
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
    addr: ClientAddr,
    ApiJson(req): ApiJson<LoginFinishRequest>,
) -> Result<Response, Response> {
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("login-finish:{}", client_key(&addr)),
            30,
            Seconds::from_secs(60),
            state.clock.now(),
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
    let email = header_email(&headers).unwrap_or("");
    let pending = take_pending(&state, &pending_key(&addr, email, false))?;

    let account_id = pending
        .account_id
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;
    if account_requires_two_factor(&state, account_id).await? {
        let mut uow = state
            .uow_factory
            .begin()
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
        let has_factor = uow
            .list_two_factors(account_id)
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
            .iter()
            .any(kagivault_domain::TwoFactorEnrollment::is_active);
        if !has_factor {
            return Err(map_app_err(&state, ApplicationError::Forbidden));
        }
    }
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

    let policy = effective_session_policy(&state, account_id).await?;
    let issued = login_finish(
        &*state.uow_factory,
        &*state.clock,
        &*state.ids,
        &*state.entropy,
        &*state.hasher,
        &*state.opaque,
        device,
        policy,
        &pending.opaque_state,
        req.credential_finalization.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    Ok(build_session_response(&state, &headers, issued))
}

fn take_pending(state: &AppState, key: &str) -> Result<PendingHandshake, Response> {
    state
        .pending_logins
        .lock()
        .ok()
        .and_then(|mut m| handshake::take_login(&mut m, key, state.clock.now()))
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
    Query(params): Query<ListParams>,
) -> Result<Json<SessionListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let page = uow
        .list_sessions_by_account_page(auth.session.account_id(), &query)
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let current = auth.session.id();
    Ok(Json(SessionListResponse {
        sessions: page
            .items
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
        next_cursor: page.next_cursor,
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
    let now = state.clock.now();
    let recent_login = now
        .as_secs()
        .saturating_sub(auth.session.issued_at().as_secs())
        <= 300;
    if !auth.session.is_stepped_up(now, Seconds::from_secs(300)) && !recent_login {
        return Err(map_app_err(&state, ApplicationError::Forbidden));
    }
    let require_two_factor = account_requires_two_factor(&state, auth.session.account_id()).await?;
    remove_two_factor(
        &*state.uow_factory,
        &*state.clock,
        auth.session.account_id(),
        map_two_factor_method(req.method),
        require_two_factor,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Computes the effective session lifetime from the global policy and any
/// enabled organization `session_lifetime` policies.
async fn effective_session_policy(
    state: &AppState,
    account_id: kagivault_domain::AccountId,
) -> Result<kagivault_domain::SessionPolicy, Response> {
    let mut idle = state.session_policy.idle();
    let mut absolute = state.session_policy.absolute();
    if let Some(org_factory) = state.org_factory.as_ref() {
        let mut uow = org_factory
            .begin()
            .await
            .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?;
        let orgs = uow
            .list_organizations_for_account(account_id)
            .await
            .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?;
        for org in orgs {
            if let Some(policy) = uow
                .get_policy(org.id(), PolicyKind::SessionLifetime)
                .await
                .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?
            {
                if !policy.is_enabled() {
                    continue;
                }
                if let Ok(cfg) = serde_json::from_str::<serde_json::Value>(policy.config_json()) {
                    if let Some(v) = cfg
                        .get("idleSecs")
                        .or_else(|| cfg.get("idleSeconds"))
                        .or_else(|| cfg.get("idle"))
                        .and_then(serde_json::Value::as_u64)
                    {
                        idle = idle.min(Seconds::from_secs(v));
                    }
                    if let Some(v) = cfg
                        .get("absoluteSecs")
                        .or_else(|| cfg.get("absoluteSeconds"))
                        .or_else(|| cfg.get("absolute"))
                        .and_then(serde_json::Value::as_u64)
                    {
                        absolute = absolute.min(Seconds::from_secs(v));
                    }
                }
            }
        }
    }
    if idle.is_zero() || absolute.is_zero() || idle > absolute {
        return Ok(state.session_policy);
    }
    kagivault_domain::SessionPolicy::new(idle, absolute)
        .map_err(|e| map_app_err(state, ApplicationError::Domain(e)))
}

/// Returns whether any active organization membership enforces `require_two_factor`.
async fn account_requires_two_factor(
    state: &AppState,
    account_id: kagivault_domain::AccountId,
) -> Result<bool, Response> {
    let Some(org_factory) = state.org_factory.as_ref() else {
        return Ok(false);
    };
    let mut uow = org_factory
        .begin()
        .await
        .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?;
    let orgs = uow
        .list_organizations_for_account(account_id)
        .await
        .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?;
    for org in orgs {
        if let Some(policy) = uow
            .get_policy(org.id(), PolicyKind::RequireTwoFactor)
            .await
            .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?
            && policy.is_enabled()
        {
            return Ok(true);
        }
    }
    Ok(false)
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
    Query(params): Query<ListParams>,
) -> Result<Json<MachineIdentityListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_machine_identities_page(
        &*state.uow_factory,
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(MachineIdentityListResponse {
        machines: page.items.iter().map(machine_dto).collect(),
        next_cursor: page.next_cursor,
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
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("2fa-enroll:{}", auth.session.account_id().as_uuid()),
            10,
            Seconds::from_secs(300),
            state.clock.now(),
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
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
    let allowed = state
        .rate_limiter
        .check_and_record(
            &format!("2fa-verify:{}", auth.session.account_id().as_uuid()),
            10,
            Seconds::from_secs(300),
            state.clock.now(),
        )
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    if !allowed {
        return Err(map_app_err(&state, ApplicationError::RateLimited));
    }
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
    addr: ClientAddr,
    ApiJson(req): ApiJson<RecoveryStartRequest>,
) -> Result<Json<LoginStartResponse>, Response> {
    let key = client_key(&addr);
    let out = recovery_login_start(
        &*state.uow_factory,
        &*state.clock,
        &*state.rate_limiter,
        &*state.opaque,
        &req.email,
        &format!("recovery-start:{key}"),
        req.credential_request.as_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let now = state.clock.now();
    let stored = state.pending_logins.lock().ok().is_some_and(|mut map| {
        handshake::insert_login(
            &mut map,
            pending_key(&addr, &req.email, true),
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
    addr: ClientAddr,
    ApiJson(req): ApiJson<RecoveryFinishRequest>,
) -> Result<StatusCode, Response> {
    let email = header_email(&headers).unwrap_or("");
    let pending = take_pending(&state, &pending_key(&addr, email, true))?;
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

#[cfg(test)]
mod tests {
    use super::resolve_client_ip;
    use axum::http::{HeaderMap, HeaderValue};
    use ipnet::IpNet;
    use std::net::IpAddr;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn nets(values: &[&str]) -> Vec<IpNet> {
        values.iter().map(|v| v.parse().unwrap()).collect()
    }

    fn xff(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn untrusted_peer_cannot_spoof_forwarded_for() {
        let trusted = nets(&["172.16.0.0/12"]);
        let headers = xff("203.0.113.1");
        assert_eq!(
            resolve_client_ip(Some(ip("198.51.100.9")), &trusted, &headers),
            Some(ip("198.51.100.9"))
        );
    }

    #[test]
    fn trusted_proxy_forwarded_for_is_used() {
        let trusted = nets(&["172.16.0.0/12"]);
        let headers = xff("203.0.113.7");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &trusted, &headers),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn trusted_proxy_chain_skips_trusted_hops() {
        let trusted = nets(&["10.0.0.0/8", "172.16.0.0/12"]);
        let headers = xff("203.0.113.7, 10.1.2.3");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.3")), &trusted, &headers),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn rightmost_untrusted_address_wins_over_spoofed_left_entry() {
        let trusted = nets(&["172.16.0.0/12"]);
        let headers = xff("192.0.2.1, 203.0.113.7");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &trusted, &headers),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn missing_or_malformed_forwarded_for_falls_back_to_peer() {
        let trusted = nets(&["172.16.0.0/12"]);
        let peer = Some(ip("172.18.0.2"));
        assert_eq!(
            resolve_client_ip(peer, &trusted, &HeaderMap::new()),
            Some(ip("172.18.0.2"))
        );
        assert_eq!(
            resolve_client_ip(peer, &trusted, &xff("not-an-ip")),
            Some(ip("172.18.0.2"))
        );
    }

    #[test]
    fn private_client_entry_is_not_collapsed_to_proxy_peer() {
        let trusted = nets(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        let headers = xff("192.168.1.50");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &trusted, &headers),
            Some(ip("192.168.1.50"))
        );
    }

    #[test]
    fn all_private_proxy_chain_returns_leftmost_entry() {
        let trusted = nets(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        let headers = xff("10.0.0.5, 192.168.1.2, 172.18.0.3");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &trusted, &headers),
            Some(ip("10.0.0.5"))
        );
    }

    #[test]
    fn empty_trusted_proxies_ignores_header() {
        let trusted = nets(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        let headers = xff("192.168.1.50");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &trusted, &headers),
            Some(ip("192.168.1.50"))
        );
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &[], &headers),
            Some(ip("172.18.0.2"))
        );
    }

    #[test]
    fn empty_trusted_proxies_ignores_public_header() {
        let trusted = nets(&["172.16.0.0/12"]);
        let headers = xff("203.0.113.7");
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &[], &headers),
            Some(ip("172.18.0.2"))
        );
        assert_eq!(
            resolve_client_ip(Some(ip("172.18.0.2")), &trusted, &headers),
            Some(ip("203.0.113.7"))
        );
    }
}
