//! Relation-based authorization decisions for organization actions.
//!
//! Roles control management operations only; they never grant decryption.

use crate::access::role::OrganizationRole;

/// Actions subject to organization authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OrgAction {
    /// View organization metadata and membership list.
    ViewOrganization,
    /// Invite, suspend, remove, or change roles of members.
    ManageMembers,
    /// Create or modify groups and group memberships.
    ManageGroups,
    /// Configure organization policies.
    ManagePolicies,
    /// View organization audit log.
    ViewAudit,
    /// Delete or transfer organization ownership.
    DeleteOrganization,
    /// Manage vault collection metadata and permissions.
    ManageCollectionMetadata,
    /// Manage secrets projects, environments, and machine identities.
    ManageSecrets,
    /// Manage certificates and expiry alerts.
    ManageCertificates,
}

/// Evaluates whether `role` is permitted to perform `action`.
#[must_use]
pub const fn is_org_action_allowed(role: OrganizationRole, action: OrgAction) -> bool {
    match action {
        OrgAction::ViewOrganization => true,
        OrgAction::ManageMembers
        | OrgAction::ManageGroups
        | OrgAction::ManagePolicies
        | OrgAction::ViewAudit
        | OrgAction::ManageCollectionMetadata
        | OrgAction::ManageSecrets
        | OrgAction::ManageCertificates => role.is_admin(),
        OrgAction::DeleteOrganization => matches!(role, OrganizationRole::Owner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_permissions_are_strictly_scoped() {
        assert!(is_org_action_allowed(
            OrganizationRole::Owner,
            OrgAction::DeleteOrganization
        ));
        assert!(!is_org_action_allowed(
            OrganizationRole::Admin,
            OrgAction::DeleteOrganization
        ));
        assert!(is_org_action_allowed(
            OrganizationRole::Admin,
            OrgAction::ManageGroups
        ));
        assert!(is_org_action_allowed(
            OrganizationRole::Admin,
            OrgAction::ManageSecrets
        ));
        assert!(!is_org_action_allowed(
            OrganizationRole::Member,
            OrgAction::ManageMembers
        ));
        assert!(!is_org_action_allowed(
            OrganizationRole::Viewer,
            OrgAction::ManageCollectionMetadata
        ));
        assert!(is_org_action_allowed(
            OrganizationRole::Viewer,
            OrgAction::ViewOrganization
        ));
    }
}
