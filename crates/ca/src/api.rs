//! Axum HTTP API for `kagivault-ca`.

use std::sync::Arc;

use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

use crate::config::ProvisionerRule;
use crate::error::CaError;
use crate::policy::CertProfile;
use crate::signer::CaSigner;
use crate::store::CaStore;

/// Shared state for `kagivault-ca` HTTP handlers.
#[derive(Clone, Debug)]
pub struct CaState {
    pub signer: Arc<CaSigner>,
    pub store: CaStore,
    pub provisioners: Arc<Vec<ProvisionerRule>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
    pub csr_pem: String,
    pub profile: CertProfile,
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignResponse {
    pub cert_pem: String,
    pub chain_pem: String,
    pub serial: String,
    pub fingerprint_sha256: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeRequest {
    pub serial: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub status: &'static str,
    pub intermediate_not_after: i64,
    pub intermediate_days_remaining: i64,
    pub root_not_after: i64,
    pub root_days_remaining: i64,
    pub warnings: Vec<&'static str>,
}

/// Builds the `kagivault-ca` Axum router.
pub fn ca_router(state: CaState) -> Router {
    Router::new()
        .route("/v1/health", get(get_health))
        .route("/v1/roots", get(get_roots))
        .route("/v1/sign", post(post_sign))
        .route("/v1/revoke", post(post_revoke))
        .route("/v1/crl.pem", get(get_crl))
        .with_state(state)
}

fn authenticate_provisioner<'a>(
    headers: &HeaderMap,
    rules: &'a [ProvisionerRule],
) -> Result<&'a ProvisionerRule, CaError> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(CaError::Unauthorized)?;
    let token = auth
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(CaError::Unauthorized)?;
    let digest = Sha256::digest(token.as_bytes());
    let digest_hex = hex_encode(&digest);

    rules
        .iter()
        .find(|r| constant_time_eq(r.token_sha256_hex.as_bytes(), digest_hex.as_bytes()))
        .ok_or(CaError::Unauthorized)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn map_err(err: CaError) -> Response {
    let (status, code) = match err {
        CaError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        CaError::Policy(_) | CaError::Config(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
        CaError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    (status, Json(serde_json::json!({ "error": code }))).into_response()
}

async fn get_health(State(state): State<CaState>) -> Json<HealthResponse> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let inter_days = (state.signer.intermediate_not_after() - now) / 86_400;
    let root_days = (state.signer.root_not_after() - now) / 86_400;
    let mut warnings = Vec::new();
    if inter_days < 30 {
        warnings.push("intermediate_ca_expiring_soon");
    }
    if root_days < 180 {
        warnings.push("root_ca_expiring_soon");
    }
    let status = if inter_days <= 0 || root_days <= 0 {
        "degraded"
    } else {
        "ok"
    };
    Json(HealthResponse {
        status,
        intermediate_not_after: state.signer.intermediate_not_after(),
        intermediate_days_remaining: inter_days,
        root_not_after: state.signer.root_not_after(),
        root_days_remaining: root_days,
        warnings,
    })
}

async fn get_roots(State(state): State<CaState>) -> Response {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "application/x-pem-file")],
        state.signer.root_cert_pem().to_owned(),
    )
        .into_response()
}

async fn post_sign(
    State(state): State<CaState>,
    headers: HeaderMap,
    Json(req): Json<SignRequest>,
) -> Response {
    let rule = match authenticate_provisioner(&headers, &state.provisioners) {
        Ok(r) => r,
        Err(e) => return map_err(e),
    };
    let signed = match state
        .signer
        .sign_csr(&req.csr_pem, req.profile, req.ttl_secs, rule)
    {
        Ok(s) => s,
        Err(e) => return map_err(e),
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if let Err(e) = state
        .store
        .record_issued(&signed, req.profile.as_str(), now)
        .await
    {
        return map_err(e);
    }
    (
        StatusCode::OK,
        Json(SignResponse {
            cert_pem: signed.cert_pem,
            chain_pem: signed.chain_pem,
            serial: signed.serial_hex,
            fingerprint_sha256: signed.fingerprint_sha256,
            issuer: signed.issuer,
            not_before: signed.not_before,
            not_after: signed.not_after,
        }),
    )
        .into_response()
}

async fn post_revoke(
    State(state): State<CaState>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> Response {
    let rule = match authenticate_provisioner(&headers, &state.provisioners) {
        Ok(r) => r,
        Err(e) => return map_err(e),
    };
    if !rule.can_revoke {
        return map_err(CaError::Unauthorized);
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    match state.store.revoke_serial(req.serial.trim(), now).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => map_err(CaError::NotFound),
        Err(e) => map_err(e),
    }
}

async fn get_crl(State(state): State<CaState>) -> Response {
    let revoked = match state.store.list_revoked().await {
        Ok(r) => r,
        Err(e) => return map_err(e),
    };
    match state.signer.build_crl(&revoked) {
        Ok(pem) => (
            StatusCode::OK,
            [(CONTENT_TYPE, "application/pkix-crl")],
            pem,
        )
            .into_response(),
        Err(e) => map_err(e),
    }
}
