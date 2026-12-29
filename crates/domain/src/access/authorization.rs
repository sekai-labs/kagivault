//! Relation-based authorization decisions for organization actions.
//!
//! Roles control management operations only; they never grant decryption.

use crate::access::role::OrganizationRole;

/// Actions subject to organization authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OrgAction {
    /// View organization metadata and membership list.
    ViewOrganization,
    /// Invite, suspend, or remove members.
    ManageMembers,
    /// Create or modify groups and group memberships.
    ManageGroups,
    /// Configure organization policies.
    ManagePolicies,
    /// View organization audit log.
    ViewAudit,
    /// Delete or transfer organization ownership.
    DeleteOrganization,
    /// Read/write collection metadata (still requires Vault key grant to decrypt).
    ManageCollectionMetadata,
}

/// Evaluates whether `role` is permitted to perform `action`.
#[must_use]
pub const fn is_org_action_allowed(role: OrganizationRole, action: OrgAction) -> bool {
    match action {
        OrgAction::ViewOrganization => true,
        OrgAction::ManageMembers | OrgAction::ManagePolicies | OrgAction::ViewAudit => {
            matches!(role, OrganizationRole::Owner | OrganizationRole::Admin)
        }
        OrgAction::ManageGroups | OrgAction::ManageCollectionMetadata => matches!(
            role,
            OrganizationRole::Owner | OrganizationRole::Admin | OrganizationRole::Manager
        ),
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
            OrganizationRole::Manager,
            OrgAction::ManageGroups
        ));
        assert!(!is_org_action_allowed(
            OrganizationRole::Manager,
            OrgAction::ManagePolicies
        ));
        assert!(!is_org_action_allowed(
            OrganizationRole::Member,
            OrgAction::ManageMembers
        ));
    }
}
