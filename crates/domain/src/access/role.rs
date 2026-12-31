//! Organization role definitions.
//!
//! Management roles never imply cryptographic decryption; collection or
//! environment decryption always requires an explicit key grant in Vault/Secrets.

/// Relation-based organization role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrganizationRole {
    /// Full organization ownership including deletion and ownership transfer.
    Owner,
    /// Administrative management (members, groups, policies, invitations).
    Admin,
    /// Legacy collection manager (compatibility only during migration).
    Manager,
    /// Standard member with access only through explicit resource permissions.
    Member,
    /// Read-only member; management and writes are refused.
    Viewer,
}

impl OrganizationRole {
    /// Stable storage/wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Manager => "manager",
            Self::Member => "member",
            Self::Viewer => "viewer",
        }
    }

    /// Whether the role is an organization administrator.
    #[must_use]
    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}
