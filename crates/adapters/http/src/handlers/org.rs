//! Axum `/api/v1/orgs` and `/app/orgs/{org_id}` handlers.

use askama::Template;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::organization::{
    accept_org_invitation, add_group_member, create_group, create_organization, invite_org_member,
    list_org_audit, offboard_member, set_org_policy,
};
use kagivault_domain::{
    AccountId, DisplayName, Email, GroupId, OrganizationId, OrganizationRole, PolicyKind, Seconds,
};
use kagivault_protocol::SecretString;

use crate::json::ApiJson;
use kagivault_protocol::organization::{
    AcceptOrgInvitationRequest, AuditEventDto, AuditListResponse, CreateGroupRequest,
    CreateOrganizationRequest, GroupMemberRequest, InviteOrgMemberRequest, InviteOrgMemberResponse,
    OffboardMemberRequest, OrganizationResponse, OrganizationRoleDto, PolicyKindDto,
    SetOrgPolicyRequest,
};
use kagivault_protocol::sync::Cursor;
use uuid::Uuid;

use crate::AppState;
use crate::auth::{authenticate_request, map_app_err};

#[derive(Template)]
#[template(path = "org.html")]
struct OrgTemplate {
    org_id: String,
    name: String,
    status: String,
    audit_count: usize,
    active_nav: &'static str,
    user_email: String,
    user_initial: String,
    preview: bool,
}

#[derive(Template)]
#[template(path = "orgs.html")]
struct OrgsTemplate {
    email: String,
    active_nav: &'static str,
    user_email: String,
    user_initial: String,
    preview: bool,
}

fn sidebar_identity(email: &str) -> (String, String) {
    let handle = email.split('@').next().unwrap_or("").to_owned();
    let initial = handle
        .chars()
        .next()
        .map(|ch| ch.to_uppercase().to_string())
        .unwrap_or_default();
    (handle, initial)
}

pub(crate) async fn get_orgs_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Html<String>, Response> {
    let auth = authenticate_request(&state, &headers, false)
        .await
        .map_err(|resp| {
            if resp.status() == StatusCode::UNAUTHORIZED {
                Redirect::to("/app/vault").into_response()
            } else {
                resp
            }
        })?;
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let account = uow
        .get_account(auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
    let email = account.email().as_str().to_owned();
    let (user_email, user_initial) = sidebar_identity(&email);
    let tpl = OrgsTemplate {
        email,
        active_nav: "orgs",
        user_email,
        user_initial,
        preview: false,
    };
    Ok(Html(
        tpl.render()
            .unwrap_or_else(|_| String::from("render error")),
    ))
}

fn map_role(role: OrganizationRoleDto) -> OrganizationRole {
    match role {
        OrganizationRoleDto::Owner => OrganizationRole::Owner,
        OrganizationRoleDto::Admin => OrganizationRole::Admin,
        OrganizationRoleDto::Manager => OrganizationRole::Manager,
        OrganizationRoleDto::Member => OrganizationRole::Member,
    }
}

fn map_policy_kind(kind: PolicyKindDto) -> PolicyKind {
    match kind {
        PolicyKindDto::RequireTwoFactor => PolicyKind::RequireTwoFactor,
        PolicyKindDto::SessionLifetime => PolicyKind::SessionLifetime,
        PolicyKindDto::DisablePersonalExport => PolicyKind::DisablePersonalExport,
    }
}

pub(crate) async fn post_create_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateOrganizationRequest>,
) -> Result<Json<OrganizationResponse>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let id = create_organization(
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        name.clone(),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    Ok(Json(OrganizationResponse {
        id: id.as_uuid(),
        name: name.as_str().to_owned(),
        status: "active".to_owned(),
    }))
}

pub(crate) async fn post_invite_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    ApiJson(req): ApiJson<InviteOrgMemberRequest>,
) -> Result<Json<InviteOrgMemberResponse>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let email =
        Email::parse(&req.email).map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let (inv_id, raw_tok) = invite_org_member(
        &**org_factory,
        &*state.clock,
        &*state.ids,
        &*state.entropy,
        &*state.hasher,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        email,
        map_role(req.role),
        Seconds::from_secs(7 * 86_400),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;

    Ok(Json(InviteOrgMemberResponse {
        invitation_id: inv_id.as_uuid(),
        invitation_token: SecretString::new(STANDARD.encode(raw_tok)),
    }))
}

pub(crate) async fn post_accept_org_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<AcceptOrgInvitationRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let email =
        Email::parse(&req.email).map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let raw_tok = STANDARD
        .decode(req.invitation_token.as_str())
        .map_err(|_| map_app_err(&state, ApplicationError::Forbidden))?;
    accept_org_invitation(
        &**org_factory,
        &*state.clock,
        &*state.ids,
        &*state.hasher,
        auth.session.account_id(),
        &email,
        &raw_tok,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    ApiJson(req): ApiJson<CreateGroupRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let name = DisplayName::parse(&req.name)
        .map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    create_group(
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        name,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::CREATED)
}

pub(crate) async fn post_add_group_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_id, group_id)): Path<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<GroupMemberRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    add_group_member(
        &**org_factory,
        &*state.clock,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        GroupId::from_uuid(group_id),
        AccountId::from_uuid(req.account_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_set_org_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    ApiJson(req): ApiJson<SetOrgPolicyRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    set_org_policy(
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        map_policy_kind(req.kind),
        req.enabled,
        req.config_json,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn post_offboard_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    ApiJson(req): ApiJson<OffboardMemberRequest>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let hook = state
        .rekey_hook
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    offboard_member(
        &**org_factory,
        &*state.uow_factory,
        &**hook,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        AccountId::from_uuid(req.account_id),
        &req.email,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_org_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Json<AuditListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let events = list_org_audit(
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        50,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    let next_cursor = Cursor::from_u64(u64::try_from(events.len()).unwrap_or(0));
    let dtos = events
        .into_iter()
        .map(|e| AuditEventDto {
            id: e.id().as_uuid(),
            organization_id: e.organization_id().map(|o| o.as_uuid()),
            actor_account_id: e.actor_account_id().map(|a| a.as_uuid()),
            subject_id: e.subject_id().map(str::to_owned),
            action: e.action().to_owned(),
            outcome: e.outcome().as_str().to_owned(),
            metadata: e.metadata().to_owned(),
            occurred_at: e.occurred_at().as_secs(),
        })
        .collect();
    Ok(Json(AuditListResponse {
        events: dtos,
        next_cursor,
    }))
}

pub(crate) async fn get_org_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Html<String>, Response> {
    let auth = authenticate_request(&state, &headers, false)
        .await
        .map_err(|resp| {
            if resp.status() == StatusCode::UNAUTHORIZED {
                Redirect::to("/app/vault").into_response()
            } else {
                resp
            }
        })?;
    let mut account_uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let account = account_uow
        .get_account(auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
    let account_email = account.email().as_str().to_owned();
    drop(account_uow);
    let (user_email, user_initial) = sidebar_identity(&account_email);
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let oid = OrganizationId::from_uuid(org_id);
    let mut uow = org_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let org = uow
        .get_organization(oid)
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
    drop(uow);

    let events = list_org_audit(&**org_factory, auth.session.account_id(), oid, 50)
        .await
        .map_err(|e| map_app_err(&state, e))?;
    let tpl = OrgTemplate {
        org_id: org_id.to_string(),
        name: org.name().as_str().to_owned(),
        status: org.status().as_str().to_owned(),
        audit_count: events.len(),
        active_nav: "orgs",
        user_email,
        user_initial,
        preview: false,
    };
    Ok(Html(
        tpl.render()
            .unwrap_or_else(|_| String::from("render error")),
    ))
}
