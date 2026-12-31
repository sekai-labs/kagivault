//! Axum `/api/v1/secrets/*` handlers for infrastructure secrets, rollback,
//! machine-identity grants, and rotation schedules.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::secrets::{
    create_environment, create_project, publish_secret_version,
    read_environment_secrets_for_machine, rollback_secret, set_rotation_schedule,
};
use kagivault_domain::{
    DisplayName, EnvironmentId, InfraSecretId, OrganizationId, ProjectId, Seconds,
};
use kagivault_protocol::Envelope;

use crate::json::ApiJson;
use kagivault_protocol::secrets::{
    CreateEnvironmentRequest, CreateProjectRequest, EncryptedSecretDto,
    PublishSecretVersionRequest, PublishSecretVersionResponse, RollbackSecretRequest,
    SetRotationScheduleRequest,
};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{authenticate_request, extract_token, map_app_err};

pub(crate) async fn post_create_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateProjectRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let id = create_project(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(req.organization_id),
        name,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn post_create_environment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    ApiJson(req): ApiJson<CreateEnvironmentRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let id = create_environment(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        ProjectId::from_uuid(project_id),
        name,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn post_publish_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
    ApiJson(req): ApiJson<PublishSecretVersionRequest>,
) -> Result<Json<PublishSecretVersionResponse>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let validator = state
        .envelope_validator
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let (secret_id, version) = publish_secret_version(
        &**sec_factory,
        &**org_factory,
        &**validator,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        EnvironmentId::from_uuid(env_id),
        name,
        req.envelope.into_bytes(),
        req.wrapped_version_key.into_bytes(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(PublishSecretVersionResponse {
        secret_id: secret_id.as_uuid(),
        version,
    }))
}

pub(crate) async fn post_rollback_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(secret_id): Path<Uuid>,
    ApiJson(req): ApiJson<RollbackSecretRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    rollback_secret(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        InfraSecretId::from_uuid(secret_id),
        req.target_version,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_set_rotation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(secret_id): Path<Uuid>,
    ApiJson(req): ApiJson<SetRotationScheduleRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let id = set_rotation_schedule(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        InfraSecretId::from_uuid(secret_id),
        Seconds::from_secs(req.interval_seconds),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

/// Machine-identity bearer endpoint returning encrypted environment secrets.
pub(crate) async fn get_machine_environment_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
) -> Result<Json<Vec<EncryptedSecretDto>>, Response> {
    let (raw_token, is_cookie) = extract_token(&headers)
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;
    if is_cookie {
        return Err(map_app_err(&state, ApplicationError::Unauthorized));
    }
    let raw_bytes = STANDARD
        .decode(raw_token)
        .map_err(|_| map_app_err(&state, ApplicationError::Unauthorized))?;
    let digest = state.hasher.sha256(&raw_bytes);

    let mut id_uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let machine = id_uow
        .find_machine_by_token_digest(digest)
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::Unauthorized))?;
    drop(id_uow);

    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let pairs = read_environment_secrets_for_machine(
        &**sec_factory,
        &*state.uow_factory,
        &*state.clock,
        machine.id(),
        EnvironmentId::from_uuid(env_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    let dtos = pairs
        .into_iter()
        .map(|(s, v, _g)| EncryptedSecretDto {
            secret_id: s.id().as_uuid(),
            name: s.name().as_str().to_owned(),
            version: v.version(),
            envelope: Envelope::new(v.envelope().as_bytes().to_vec()),
            wrapped_version_key: Envelope::new(v.wrapped_version_key().as_bytes().to_vec()),
        })
        .collect();
    Ok(Json(dtos))
}
