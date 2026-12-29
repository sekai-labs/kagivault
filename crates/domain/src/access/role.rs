//! Organization role definitions.
//!
//! Management roles never imply cryptographic decryption; collection or
//! environment decryption always requires an explicit key grant in Vault/Secrets.

/// Relation-based organization role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrganizationRole {
    /// Full organization ownership including billing/deletion/transfer.
    Owner,
    /// Administrative management (members, groups, policies, invitations).
    Admin,
    /// Collection/group management without org-wide policy control.
    Manager,
    /// Standard member.
    Member,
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
        }
    }
}
