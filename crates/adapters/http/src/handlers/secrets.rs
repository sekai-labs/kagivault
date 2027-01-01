//! Axum `/api/v1/secrets/*` handlers for infrastructure secrets, rollback,
//! environment permissions, machine-identity grants, and rotation schedules.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::secrets::{
    create_environment, create_project, grant_machine_environment, list_environment_access_page,
    list_environment_secrets_page, list_environments_page, list_machine_environment_grants_page,
    list_projects_page, list_secret_versions_page, publish_secret_version,
    read_environment_secrets_for_machine, revoke_environment_access, revoke_machine_environment,
    rollback_secret, set_environment_access, set_rotation_schedule,
};
use kagivault_domain::{
    AccountId, DisplayName, EnvironmentId, InfraSecretId, MachineIdentityId, OrganizationId,
    ProjectId, Seconds,
};
use kagivault_protocol::Envelope;
use kagivault_protocol::secrets::{
    CreateEnvironmentRequest, CreateProjectRequest, EncryptedSecretDto, EnvironmentAccessDto,
    EnvironmentAccessListResponse, EnvironmentAccessRequest, EnvironmentDto,
    EnvironmentListResponse, GrantMachineEnvironmentRequest, MachineEnvironmentGrantDto,
    MachineEnvironmentGrantListResponse, MachineEnvironmentResponse, ProjectDto,
    ProjectListResponse, PublishSecretVersionRequest, PublishSecretVersionResponse,
    RollbackSecretRequest, SecretListResponse, SecretSummaryDto, SecretVersionDto,
    SecretVersionListResponse, SetRotationScheduleRequest,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::AppState;
use crate::auth::{authenticate_request, extract_token, map_app_err};
use crate::handlers::list::{ListParams, list_query};
use crate::json::ApiJson;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectsQuery {
    pub organization_id: Option<Uuid>,
    #[serde(flatten)]
    pub list: ListParams,
}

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
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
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

pub(crate) async fn get_projects(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ProjectsQuery>,
) -> Result<Json<ProjectListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_id = query
        .organization_id
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
    let list_query = list_query(&state, query.list)?;
    let page = list_projects_page(
        &**sec_factory,
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &list_query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(ProjectListResponse {
        projects: page
            .items
            .into_iter()
            .map(|p| ProjectDto {
                id: p.id().as_uuid(),
                organization_id: p.organization_id().as_uuid(),
                name: p.name().as_str().to_owned(),
                created_at: p.created_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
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

pub(crate) async fn get_environments(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<EnvironmentListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_environments_page(
        &**sec_factory,
        &**org_factory,
        auth.session.account_id(),
        ProjectId::from_uuid(project_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(EnvironmentListResponse {
        environments: page
            .items
            .into_iter()
            .map(|e| EnvironmentDto {
                id: e.id().as_uuid(),
                project_id: e.project_id().as_uuid(),
                name: e.name().as_str().to_owned(),
                created_at: e.created_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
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

pub(crate) async fn get_environment_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<SecretListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_environment_secrets_page(
        &**sec_factory,
        &**org_factory,
        auth.session.account_id(),
        EnvironmentId::from_uuid(env_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(SecretListResponse {
        secrets: page
            .items
            .into_iter()
            .map(|s| SecretSummaryDto {
                secret_id: s.id().as_uuid(),
                environment_id: s.environment_id().as_uuid(),
                name: s.name().as_str().to_owned(),
                current_version: s.current_version(),
                latest_version: s.latest_version(),
                updated_at: s.updated_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn get_secret_versions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(secret_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<SecretVersionListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_secret_versions_page(
        &**sec_factory,
        &**org_factory,
        auth.session.account_id(),
        InfraSecretId::from_uuid(secret_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(SecretVersionListResponse {
        versions: page
            .items
            .into_iter()
            .map(|v| SecretVersionDto {
                secret_id: v.secret_id().as_uuid(),
                version: v.version(),
                envelope: Envelope::new(v.envelope().as_bytes().to_vec()),
                wrapped_version_key: Envelope::new(v.wrapped_version_key().as_bytes().to_vec()),
                created_at: v.created_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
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

pub(crate) async fn post_environment_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
    ApiJson(req): ApiJson<EnvironmentAccessRequest>,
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
    set_environment_access(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        EnvironmentId::from_uuid(env_id),
        AccountId::from_uuid(req.account_id),
        req.can_read,
        req.can_write,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_environment_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((env_id, account_id)): Path<(Uuid, Uuid)>,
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
    revoke_environment_access(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        EnvironmentId::from_uuid(env_id),
        AccountId::from_uuid(account_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_environment_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<EnvironmentAccessListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_environment_access_page(
        &**sec_factory,
        &**org_factory,
        auth.session.account_id(),
        EnvironmentId::from_uuid(env_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(EnvironmentAccessListResponse {
        grants: page
            .items
            .into_iter()
            .map(|g| EnvironmentAccessDto {
                environment_id: g.environment_id.as_uuid(),
                account_id: g.account_id.as_uuid(),
                can_read: g.can_read,
                can_write: g.can_write,
                granted_at: g.granted_at.as_secs(),
                revoked_at: g.revoked_at.map(|t| t.as_secs()),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn post_machine_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
    ApiJson(req): ApiJson<GrantMachineEnvironmentRequest>,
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
    let verifier = state
        .grant_verifier
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let keys = {
        let mut uow = state
            .uow_factory
            .begin()
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
        uow.get_account_keys(auth.session.account_id())
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
            .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?
    };
    let id = grant_machine_environment(
        &**sec_factory,
        &*state.uow_factory,
        &**org_factory,
        &**verifier,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        &keys.signing_public_key,
        MachineIdentityId::from_uuid(req.machine_identity_id),
        EnvironmentId::from_uuid(env_id),
        req.payload.into_bytes(),
        *req.signature.as_bytes(),
        Seconds::from_secs(req.ttl_seconds),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn delete_machine_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((env_id, machine_id)): Path<(Uuid, Uuid)>,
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
    revoke_machine_environment(
        &**sec_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        MachineIdentityId::from_uuid(machine_id),
        EnvironmentId::from_uuid(env_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_machine_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<MachineEnvironmentGrantListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let sec_factory = state
        .secrets_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_machine_environment_grants_page(
        &**sec_factory,
        &**org_factory,
        auth.session.account_id(),
        EnvironmentId::from_uuid(env_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(MachineEnvironmentGrantListResponse {
        grants: page
            .items
            .into_iter()
            .map(|g| MachineEnvironmentGrantDto {
                id: g.id().as_uuid(),
                machine_identity_id: g.machine_identity_id().as_uuid(),
                environment_id: g.environment_id().as_uuid(),
                signer_account_id: g.signer_account_id().as_uuid(),
                payload: kagivault_protocol::GrantPayload::new(g.payload().as_bytes().to_vec()),
                signature: kagivault_protocol::Signature::new(*g.signature()),
                expires_at: g.expires_at().as_secs(),
                revoked_at: g.revoked_at().map(|t| t.as_secs()),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

/// Machine-identity bearer endpoint returning the signed grant and encrypted secrets.
pub(crate) async fn get_machine_environment_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(env_id): Path<Uuid>,
) -> Result<Json<MachineEnvironmentResponse>, Response> {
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
    let first = pairs
        .first()
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
    let grant = first.2.clone();
    let signer = grant.signer_account_id();
    let signer_signing_key = {
        let mut uow = state
            .uow_factory
            .begin()
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
        uow.get_account_keys(signer)
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
            .map(|k| k.signing_public_key)
    };
    let secrets = pairs
        .into_iter()
        .map(|(s, v, _)| EncryptedSecretDto {
            secret_id: s.id().as_uuid(),
            name: s.name().as_str().to_owned(),
            version: v.version(),
            envelope: Envelope::new(v.envelope().as_bytes().to_vec()),
            wrapped_version_key: Envelope::new(v.wrapped_version_key().as_bytes().to_vec()),
        })
        .collect();
    Ok(Json(MachineEnvironmentResponse {
        grant_id: grant.id().as_uuid(),
        signer_account_id: signer.as_uuid(),
        signer_signing_public_key: signer_signing_key.map(kagivault_protocol::PublicKey::new),
        payload: kagivault_protocol::GrantPayload::new(grant.payload().as_bytes().to_vec()),
        signature: kagivault_protocol::Signature::new(*grant.signature()),
        secrets,
    }))
}
