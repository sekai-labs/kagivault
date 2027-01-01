//! Axum `/api/v1/orgs` and `/app/orgs/{org_id}` handlers.

use askama::Template;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ApplicationError;
use kagivault_application::certificate::{
    add_certificate, certificate_alerts_page, delete_certificate as remove_certificate,
    list_certificates_page,
};
use kagivault_application::organization::{
    accept_org_invitation, add_group_member, create_group, create_organization, invite_org_member,
    list_org_audit, list_org_audit_page, list_org_groups_page, list_org_invitations_page,
    list_org_members, list_org_members_page, list_org_policies_page, list_organizations_page,
    offboard_member, set_org_policy,
};
use kagivault_domain::{
    AccountId, CertificateId, CertificateSource, DisplayName, Email, GroupId, OrganizationId,
    OrganizationRole, PolicyKind, Seconds, Timestamp,
};
use kagivault_protocol::SecretString;

use crate::json::ApiJson;
use kagivault_protocol::certificate::{
    AddCertificateRequest, CertificateAlertDto, CertificateAlertsResponse, CertificateDto,
    CertificateListResponse, CertificateSourceDto,
};
use kagivault_protocol::organization::{
    AcceptOrgInvitationRequest, AuditEventDto, AuditListResponse, CreateGroupRequest,
    CreateOrganizationRequest, GroupDto, GroupMemberRequest, InviteOrgMemberRequest,
    InviteOrgMemberResponse, MemberDto, OffboardMemberRequest, OrgGroupsResponse, OrgInvitationDto,
    OrgInvitationsResponse, OrgMembersResponse, OrgPoliciesResponse, OrgPolicyDto,
    OrganizationListResponse, OrganizationResponse, OrganizationRoleDto, PolicyKindDto,
    SetOrgPolicyRequest,
};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{authenticate_request, map_app_err};
use crate::handlers::list::{ListParams, list_query};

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
        OrganizationRoleDto::Member => OrganizationRole::Member,
        OrganizationRoleDto::Viewer => OrganizationRole::Viewer,
    }
}

fn role_dto(role: OrganizationRole) -> OrganizationRoleDto {
    match role {
        OrganizationRole::Owner => OrganizationRoleDto::Owner,
        OrganizationRole::Admin => OrganizationRoleDto::Admin,
        OrganizationRole::Member => OrganizationRoleDto::Member,
        OrganizationRole::Viewer => OrganizationRoleDto::Viewer,
    }
}

fn policy_kind_dto(kind: PolicyKind) -> PolicyKindDto {
    match kind {
        PolicyKind::RequireTwoFactor => PolicyKindDto::RequireTwoFactor,
        PolicyKind::SessionLifetime => PolicyKindDto::SessionLifetime,
        PolicyKind::DisablePersonalExport => PolicyKindDto::DisablePersonalExport,
    }
}

fn certificate_dto(cert: &kagivault_domain::Certificate) -> CertificateDto {
    CertificateDto {
        id: cert.id().as_uuid(),
        organization_id: cert.organization_id().as_uuid(),
        name: cert.name().to_owned(),
        domains: cert.domains().to_vec(),
        serial: cert.serial().to_owned(),
        fingerprint_sha256: cert.fingerprint_sha256().to_owned(),
        issuer: cert.issuer().to_owned(),
        pem: cert.pem().to_owned(),
        source: match cert.source() {
            CertificateSource::Acme => CertificateSourceDto::Acme,
            CertificateSource::Imported => CertificateSourceDto::Imported,
        },
        not_before: cert.not_before().as_secs(),
        not_after: cert.not_after().as_secs(),
        created_at: cert.created_at().as_secs(),
        updated_at: cert.updated_at().as_secs(),
    }
}

pub(crate) async fn get_orgs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Result<Json<OrganizationListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_organizations_page(&**org_factory, auth.session.account_id(), &query)
        .await
        .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(OrganizationListResponse {
        organizations: page
            .items
            .into_iter()
            .map(|o| OrganizationResponse {
                id: o.id().as_uuid(),
                name: o.name().as_str().to_owned(),
                status: o.status().as_str().to_owned(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn get_org_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<OrgMembersResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_org_members_page(
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(OrgMembersResponse {
        members: page
            .items
            .into_iter()
            .map(|m| MemberDto {
                account_id: m.account_id().as_uuid(),
                role: role_dto(m.role()),
                status: m.status().as_str().to_owned(),
                created_at: m.created_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn get_org_invitations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<OrgInvitationsResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_org_invitations_page(
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(OrgInvitationsResponse {
        invitations: page
            .items
            .into_iter()
            .map(|i| OrgInvitationDto {
                id: i.id().as_uuid(),
                email: i.email().as_str().to_owned(),
                role: role_dto(i.role()),
                expires_at: i.expires_at().as_secs(),
                accepted_at: i.accepted_at().map(|t| t.as_secs()),
                revoked_at: i.revoked_at().map(|t| t.as_secs()),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn get_org_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<OrgGroupsResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_org_groups_page(
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(OrgGroupsResponse {
        groups: page
            .items
            .into_iter()
            .map(|g| GroupDto {
                id: g.id().as_uuid(),
                name: g.name().as_str().to_owned(),
                created_at: g.created_at().as_secs(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn get_org_policies(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<OrgPoliciesResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_org_policies_page(
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(OrgPoliciesResponse {
        policies: page
            .items
            .into_iter()
            .map(|p| OrgPolicyDto {
                kind: policy_kind_dto(p.kind()),
                enabled: p.is_enabled(),
                config_json: p.config_json().to_owned(),
            })
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn get_certificates(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<CertificateListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let cert_factory = state
        .cert_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_certificates_page(
        &**cert_factory,
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(CertificateListResponse {
        certificates: page.items.iter().map(certificate_dto).collect(),
        next_cursor: page.next_cursor,
    }))
}

pub(crate) async fn post_add_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    ApiJson(req): ApiJson<AddCertificateRequest>,
) -> Result<Json<Uuid>, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let cert_factory = state
        .cert_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    if req.organization_id != org_id {
        return Err(map_app_err(&state, ApplicationError::NotFound));
    }
    let source = match req.source {
        CertificateSourceDto::Acme => CertificateSource::Acme,
        CertificateSourceDto::Imported => CertificateSource::Imported,
    };
    let id = add_certificate(
        &**cert_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        req.name,
        req.domains,
        req.serial,
        req.fingerprint_sha256,
        req.issuer,
        req.pem,
        source,
        Timestamp::from_secs(req.not_before),
        Timestamp::from_secs(req.not_after),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(Json(id.as_uuid()))
}

pub(crate) async fn delete_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_id, cert_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, Response> {
    let auth = authenticate_request(&state, &headers, true).await?;
    let cert_factory = state
        .cert_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    remove_certificate(
        &**cert_factory,
        &**org_factory,
        &*state.clock,
        &*state.ids,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        CertificateId::from_uuid(cert_id),
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_certificate_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Query(params): Query<ListParams>,
) -> Result<Json<CertificateAlertsResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let cert_factory = state
        .cert_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = certificate_alerts_page(
        &**cert_factory,
        &**org_factory,
        &*state.clock,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        Seconds::from_secs(
            u64::try_from(kagivault_application::certificate::CERTIFICATE_ALERT_THRESHOLD_SECS)
                .unwrap_or(2_592_000),
        ),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    let next_cursor = page.next_cursor;
    Ok(Json(CertificateAlertsResponse {
        alerts: page
            .items
            .into_iter()
            .map(|(cert, status, remaining)| CertificateAlertDto {
                certificate: certificate_dto(&cert),
                status: match status {
                    kagivault_domain::CertificateExpiry::Valid => "valid",
                    kagivault_domain::CertificateExpiry::ExpiringSoon => "expiring_soon",
                    kagivault_domain::CertificateExpiry::Expired => "expired",
                }
                .to_owned(),
                seconds_until_expiry: remaining,
            })
            .collect(),
        next_cursor,
    }))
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
    let requested_email =
        Email::parse(&req.email).map_err(|e| map_app_err(&state, ApplicationError::Domain(e)))?;
    let account_email = {
        let mut id_uow = state
            .uow_factory
            .begin()
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
        let account = id_uow
            .get_account(auth.session.account_id())
            .await
            .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
            .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
        account.email().clone()
    };
    if requested_email != account_email {
        return Err(map_app_err(&state, ApplicationError::Forbidden));
    }
    let raw_tok = STANDARD
        .decode(req.invitation_token.as_str())
        .map_err(|_| map_app_err(&state, ApplicationError::Forbidden))?;
    accept_org_invitation(
        &**org_factory,
        &*state.clock,
        &*state.ids,
        &*state.hasher,
        auth.session.account_id(),
        &account_email,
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
    Query(params): Query<ListParams>,
) -> Result<Json<AuditListResponse>, Response> {
    let auth = authenticate_request(&state, &headers, false).await?;
    let query = list_query(&state, params)?;
    let org_factory = state
        .org_factory
        .as_ref()
        .ok_or_else(|| map_app_err(&state, ApplicationError::Forbidden))?;
    let page = list_org_audit_page(
        &**org_factory,
        auth.session.account_id(),
        OrganizationId::from_uuid(org_id),
        &query,
    )
    .await
    .map_err(|e| map_app_err(&state, e))?;
    let next_cursor = page.next_cursor;
    let dtos = page
        .items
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
    // Verify active membership before loading org metadata.
    list_org_members(&**org_factory, auth.session.account_id(), oid)
        .await
        .map_err(|e| map_app_err(&state, e))?;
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
        .unwrap_or_default();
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
