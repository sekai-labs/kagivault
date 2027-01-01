//! Versioned `/api/v1` organization, access, policy, and audit DTOs.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::SecretString;

/// Wire representation of an organization role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationRoleDto {
    Owner,
    Admin,
    Member,
    Viewer,
}

/// Request to create an organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateOrganizationRequest {
    pub name: String,
}

/// Organization summary response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrganizationResponse {
    pub id: Uuid,
    pub name: String,
    pub status: String,
}

/// Request to invite a member to an organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InviteOrgMemberRequest {
    pub email: String,
    pub role: OrganizationRoleDto,
}

/// Response after issuing an organization invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InviteOrgMemberResponse {
    pub invitation_id: Uuid,
    pub invitation_token: SecretString,
}

/// Request to accept an organization invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptOrgInvitationRequest {
    pub email: String,
    pub invitation_token: SecretString,
}

/// Request to create a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateGroupRequest {
    pub name: String,
}

/// Request to add a member to a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupMemberRequest {
    pub account_id: Uuid,
}

/// Supported organization policy kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKindDto {
    RequireTwoFactor,
    SessionLifetime,
    DisablePersonalExport,
}

/// Request to set an organization policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetOrgPolicyRequest {
    pub kind: PolicyKindDto,
    pub enabled: bool,
    pub config_json: String,
}

/// Request to offboard a member from an organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OffboardMemberRequest {
    pub account_id: Uuid,
    pub email: String,
}

/// Append-only audit event DTO (metadata only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEventDto {
    pub id: Uuid,
    pub organization_id: Option<Uuid>,
    pub actor_account_id: Option<Uuid>,
    pub subject_id: Option<String>,
    pub action: String,
    pub outcome: String,
    pub metadata: String,
    pub occurred_at: i64,
}

/// Cursor-paginated audit event listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditListResponse {
    pub events: Vec<AuditEventDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrganizationListResponse {
    pub organizations: Vec<OrganizationResponse>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberDto {
    pub account_id: Uuid,
    pub role: OrganizationRoleDto,
    pub status: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgMembersResponse {
    pub members: Vec<MemberDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupDto {
    pub id: Uuid,
    pub name: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgGroupsResponse {
    pub groups: Vec<GroupDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgPolicyDto {
    pub kind: PolicyKindDto,
    pub enabled: bool,
    pub config_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgPoliciesResponse {
    pub policies: Vec<OrgPolicyDto>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgInvitationDto {
    pub id: Uuid,
    pub email: String,
    pub role: OrganizationRoleDto,
    pub expires_at: i64,
    pub accepted_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgInvitationsResponse {
    pub invitations: Vec<OrgInvitationDto>,
    pub next_cursor: Option<String>,
}
