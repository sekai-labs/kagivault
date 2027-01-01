//! Request authentication, CSRF/origin validation, security headers, and error mapping.

use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::ports::TokenHasher;
use kagivault_domain::{DeviceKind, SecretDigest, Session, SessionState, TwoFactorMethod};
use kagivault_protocol::auth::{
    DeviceKind as ProtoDeviceKind, LoginFinishResponse, TwoFactorMethodDto,
};
use kagivault_protocol::{ErrorBody, ErrorCode, ErrorResponse, SecretString};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;

const SESSION_COOKIE_NAME: &str = "kagivault_session";
const CSRF_HEADER_NAME: &str = "x-csrf-token";
const STRICT_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

pub(crate) async fn security_headers_and_origin(
    State(state): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let is_mutation = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_mutation {
        // Strict Origin check whenever Origin header is present or cookie auth is used.
        let has_cookie = req
            .headers()
            .get(COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.contains(SESSION_COOKIE_NAME));
        let origin = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok());
        if let Some(origin_val) = origin {
            if origin_val != state.public_origin {
                return api_error(
                    StatusCode::FORBIDDEN,
                    ErrorCode::Forbidden,
                    state.ids.next_uuid(),
                );
            }
        } else if has_cookie {
            return api_error(
                StatusCode::FORBIDDEN,
                ErrorCode::Forbidden,
                state.ids.next_uuid(),
            );
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(STRICT_CSP),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    if !state.dev_mode {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

pub(crate) async fn api_no_store(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(crate) struct AuthenticatedRequest {
    pub(crate) session: Session,
    raw_token: Vec<u8>,
    is_cookie: bool,
}

impl AuthenticatedRequest {
    /// CSRF token bound to this browser session, or `None` for bearer clients.
    pub(crate) fn csrf_token(&self, state: &AppState) -> Option<String> {
        if self.is_cookie {
            Some(derive_csrf_token(&*state.hasher, &self.raw_token))
        } else {
            None
        }
    }
}

pub(crate) async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf_for_cookie: bool,
) -> Result<AuthenticatedRequest, Response> {
    authenticate_inner(state, headers, require_csrf_for_cookie, false).await
}

/// Accepts both active and second-factor-pending sessions.
///
/// Only the second-factor verification and logout endpoints may use this;
/// every other authenticated endpoint requires an active session.
pub(crate) async fn authenticate_request_allow_pending(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf_for_cookie: bool,
) -> Result<AuthenticatedRequest, Response> {
    authenticate_inner(state, headers, require_csrf_for_cookie, true).await
}

async fn authenticate_inner(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf_for_cookie: bool,
    allow_pending: bool,
) -> Result<AuthenticatedRequest, Response> {
    let (raw_token, is_cookie) =
        extract_token(headers).ok_or_else(|| map_app_err(state, ApplicationError::Unauthorized))?;
    let raw_bytes = STANDARD
        .decode(raw_token)
        .map_err(|_| map_app_err(state, ApplicationError::Unauthorized))?;
    if is_cookie && require_csrf_for_cookie {
        let expected_csrf = derive_csrf_token(&*state.hasher, &raw_bytes);
        let provided_csrf = headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !csrf_matches(provided_csrf, &expected_csrf) {
            return Err(map_app_err(state, ApplicationError::Forbidden));
        }
    }

    let digest: SecretDigest = state.hasher.sha256(&raw_bytes);
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?;
    let session = uow
        .find_session_by_token_digest(digest)
        .await
        .map_err(|e| map_app_err(state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(state, ApplicationError::Unauthorized))?;
    let state_now = state.clock.now();
    if session.state() == SessionState::Revoked || session.is_expired(state_now) {
        return Err(map_app_err(state, ApplicationError::Unauthorized));
    }
    if !allow_pending && session.state() != SessionState::Active {
        return Err(map_app_err(state, ApplicationError::Unauthorized));
    }
    Ok(AuthenticatedRequest {
        session,
        raw_token: raw_bytes,
        is_cookie,
    })
}

/// Clears the browser session cookie.
#[must_use]
pub(crate) fn clear_session_cookie(dev_mode: bool) -> HeaderValue {
    let secure_attr = if dev_mode { "" } else { "; Secure" };
    let value = format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT{secure_attr}"
    );
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub(crate) fn build_session_response(
    state: &AppState,
    headers: &HeaderMap,
    issued: kagivault_application::identity::IssuedSession,
) -> Response {
    let encoded_token = STANDARD.encode(issued.raw_token);
    let is_native = headers
        .get("x-kagivault-client")
        .and_then(|v| v.to_str().ok())
        == Some("native");

    if is_native {
        let body = LoginFinishResponse {
            session_id: issued.session_id.as_uuid(),
            bearer_token: Some(SecretString::new(encoded_token)),
            csrf_token: None,
            requires_two_factor: issued.requires_two_factor,
        };
        (StatusCode::OK, Json(body)).into_response()
    } else {
        let csrf = derive_csrf_token(&*state.hasher, &issued.raw_token);
        let secure_attr = if state.dev_mode { "" } else { "; Secure" };
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={encoded_token}; HttpOnly; SameSite=Strict; Path=/{secure_attr}"
        );
        let body = LoginFinishResponse {
            session_id: issued.session_id.as_uuid(),
            bearer_token: None,
            csrf_token: Some(SecretString::new(csrf)),
            requires_two_factor: issued.requires_two_factor,
        };
        let mut resp = (StatusCode::OK, Json(body)).into_response();
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(SET_COOKIE, val);
        }
        resp
    }
}

fn csrf_matches(provided: &str, expected: &str) -> bool {
    bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
}

pub(crate) fn derive_csrf_token(hasher: &dyn TokenHasher, raw_token: &[u8]) -> String {
    let mut buf = Vec::with_capacity(5 + raw_token.len());
    buf.extend_from_slice(b"csrf:");
    buf.extend_from_slice(raw_token);
    STANDARD.encode(hasher.sha256(&buf).as_bytes())
}

pub(crate) fn extract_token(headers: &HeaderMap) -> Option<(&str, bool)> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(bearer) = auth.strip_prefix("Bearer ")
    {
        return Some((bearer.trim(), false));
    }
    if let Some(cookie_hdr) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
                return Some((val, true));
            }
        }
    }
    None
}

pub(crate) fn header_email(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-kagivault-email")
        .and_then(|v| v.to_str().ok())
}

pub(crate) fn map_device_kind(kind: ProtoDeviceKind) -> DeviceKind {
    match kind {
        ProtoDeviceKind::Web => DeviceKind::Web,
        ProtoDeviceKind::Extension => DeviceKind::Extension,
        ProtoDeviceKind::Cli => DeviceKind::Cli,
        ProtoDeviceKind::Mobile => DeviceKind::Mobile,
        ProtoDeviceKind::Other => DeviceKind::Other,
    }
}

pub(crate) fn map_two_factor_method(method: TwoFactorMethodDto) -> TwoFactorMethod {
    match method {
        TwoFactorMethodDto::Totp => TwoFactorMethod::Totp,
        TwoFactorMethodDto::Email => TwoFactorMethod::Email,
        TwoFactorMethodDto::Webauthn => TwoFactorMethod::WebAuthn,
        TwoFactorMethodDto::RecoveryCode => TwoFactorMethod::RecoveryCode,
    }
}

pub(crate) fn map_app_err(state: &AppState, err: ApplicationError) -> Response {
    let (status, code) = match err {
        ApplicationError::NotFound => (StatusCode::NOT_FOUND, ErrorCode::NotFound),
        ApplicationError::Forbidden => (StatusCode::FORBIDDEN, ErrorCode::Forbidden),
        ApplicationError::Unauthorized => (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized),
        ApplicationError::Conflict => (StatusCode::CONFLICT, ErrorCode::Conflict),
        ApplicationError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited),
        ApplicationError::Domain(_) | ApplicationError::Crypto => {
            (StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest)
        }
        ApplicationError::Store(kagivault_application::StoreError::InvalidInput) => {
            (StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest)
        }
        ApplicationError::Store(_) => (StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal),
    };
    api_error(status, code, state.ids.next_uuid())
}

pub(crate) fn api_error(status: StatusCode, code: ErrorCode, correlation_id: Uuid) -> Response {
    let body = ErrorResponse {
        error: ErrorBody {
            code,
            correlation_id,
        },
    };
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}
