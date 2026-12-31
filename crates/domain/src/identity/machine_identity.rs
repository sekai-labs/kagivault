//! Machine identity aggregate.

use crate::error::DomainError;
use crate::identity::account::DisplayName;
use crate::ids::{MachineIdentityId, OrganizationId};
use crate::time::Timestamp;
use crate::value::SecretDigest;

/// Scope granted to a machine-identity token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenScope {
    /// Read encrypted environment secrets.
    ReadSecrets,
    /// Write encrypted environment secrets.
    WriteSecrets,
    /// Rotate or revoke machine-identity tokens.
    ManageTokens,
}

/// A scoped bearer token bound to one machine identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenState {
    digest: SecretDigest,
    expires_at: Timestamp,
}

impl TokenState {
    /// Digest stored by the server; the token itself is never persisted.
    #[must_use]
    pub const fn digest(&self) -> SecretDigest {
        self.digest
    }

    /// Token expiry.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// A machine identity owned by an organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineIdentity {
    id: MachineIdentityId,
    organization_id: OrganizationId,
    name: DisplayName,
    token: Option<TokenState>,
    scopes: Vec<TokenScope>,
    last_used_at: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    agreement_public_key: Option<[u8; 32]>,
    signing_public_key: Option<[u8; 32]>,
}

impl MachineIdentity {
    /// Creates an identity without a token.
    #[must_use]
    pub fn register(
        id: MachineIdentityId,
        organization_id: OrganizationId,
        name: DisplayName,
    ) -> Self {
        Self {
            id,
            organization_id,
            name,
            token: None,
            scopes: Vec::new(),
            last_used_at: None,
            revoked_at: None,
            agreement_public_key: None,
            signing_public_key: None,
        }
    }

    /// Rebuilds a machine identity from persistence.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the stored machine identity fields"
    )]
    #[must_use]
    pub fn restore(
        id: MachineIdentityId,
        organization_id: OrganizationId,
        name: DisplayName,
        token: Option<TokenState>,
        scopes: Vec<TokenScope>,
        last_used_at: Option<Timestamp>,
        revoked_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            organization_id,
            name,
            token,
            scopes,
            last_used_at,
            revoked_at,
            agreement_public_key: None,
            signing_public_key: None,
        }
    }

    /// Rebuilds a machine identity including its public keys.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn restore_with_keys(
        id: MachineIdentityId,
        organization_id: OrganizationId,
        name: DisplayName,
        token: Option<TokenState>,
        scopes: Vec<TokenScope>,
        last_used_at: Option<Timestamp>,
        revoked_at: Option<Timestamp>,
        agreement_public_key: Option<[u8; 32]>,
        signing_public_key: Option<[u8; 32]>,
    ) -> Self {
        let mut machine = Self::restore(
            id,
            organization_id,
            name,
            token,
            scopes,
            last_used_at,
            revoked_at,
        );
        machine.agreement_public_key = agreement_public_key;
        machine.signing_public_key = signing_public_key;
        machine
    }

    /// Sets the X25519 and Ed25519 public keys for this machine identity.
    pub fn set_public_keys(
        &mut self,
        agreement_public_key: [u8; 32],
        signing_public_key: [u8; 32],
    ) -> Result<(), DomainError> {
        if self.is_revoked() {
            return Err(DomainError::InvalidTransition {
                entity: "machine identity",
                from: "revoked",
                action: "set public keys",
            });
        }
        self.agreement_public_key = Some(agreement_public_key);
        self.signing_public_key = Some(signing_public_key);
        Ok(())
    }

    /// Restores stored public keys without validating lifecycle state.
    pub fn restore_public_keys(
        &mut self,
        agreement_public_key: Option<[u8; 32]>,
        signing_public_key: Option<[u8; 32]>,
    ) {
        self.agreement_public_key = agreement_public_key;
        self.signing_public_key = signing_public_key;
    }

    /// X25519 public key used as an HPKE grant recipient.
    #[must_use]
    pub const fn agreement_public_key(&self) -> Option<[u8; 32]> {
        self.agreement_public_key
    }

    /// Ed25519 public key for machine-signed requests.
    #[must_use]
    pub const fn signing_public_key(&self) -> Option<[u8; 32]> {
        self.signing_public_key
    }

    /// Constructs a [`TokenState`] from stored digest and expiry.
    #[must_use]
    pub const fn restore_token(digest: SecretDigest, expires_at: Timestamp) -> TokenState {
        TokenState { digest, expires_at }
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> MachineIdentityId {
        self.id
    }

    /// Owning organization.
    #[must_use]
    pub const fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    /// Name.
    #[must_use]
    pub fn name(&self) -> &DisplayName {
        &self.name
    }

    /// Current token state.
    #[must_use]
    pub const fn token(&self) -> Option<TokenState> {
        self.token
    }

    /// Revocation time, if revoked.
    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    /// Scopes bound to this machine identity's token.
    #[must_use]
    pub fn scopes(&self) -> &[TokenScope] {
        &self.scopes
    }

    /// Last time the token was used, if recorded.
    #[must_use]
    pub const fn last_used_at(&self) -> Option<Timestamp> {
        self.last_used_at
    }

    /// Updates token scopes.
    pub fn set_scopes(&mut self, scopes: Vec<TokenScope>) -> Result<(), DomainError> {
        if self.is_revoked() {
            return Err(DomainError::InvalidTransition {
                entity: "machine identity",
                from: "revoked",
                action: "set scopes",
            });
        }
        self.scopes = scopes;
        Ok(())
    }

    /// Records token usage at `now`.
    pub fn record_token_use(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.is_revoked() || self.token.is_none() {
            return Err(DomainError::InvalidTransition {
                entity: "machine identity",
                from: "inactive",
                action: "use token",
            });
        }
        self.last_used_at = Some(now);
        Ok(())
    }

    /// Whether the identity is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Issues or replaces the token.
    pub fn issue_token(
        &mut self,
        digest: SecretDigest,
        expires_at: Timestamp,
    ) -> Result<(), DomainError> {
        if self.is_revoked() {
            return Err(DomainError::InvalidTransition {
                entity: "machine identity",
                from: "revoked",
                action: "issue token",
            });
        }
        self.token = Some(TokenState { digest, expires_at });
        Ok(())
    }

    /// Removes the token without revoking the identity.
    pub fn revoke_token(&mut self) {
        self.token = None;
    }

    /// Revokes the identity and removes its token. Repeated revocation is a no-op.
    pub fn revoke(&mut self, now: Timestamp) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
        self.token = None;
    }

    /// Whether a token is present and unexpired at `now`.
    #[must_use]
    pub fn token_valid(&self, now: Timestamp) -> bool {
        !self.is_revoked() && self.token.is_some_and(|token| now < token.expires_at())
    }
}

#[cfg(test)]
mod tests {
    use super::MachineIdentity;
    use crate::identity::account::DisplayName;
    use crate::ids::{MachineIdentityId, OrganizationId};
    use crate::time::Timestamp;
    use crate::value::SecretDigest;
    use uuid::Uuid;

    fn identity() -> MachineIdentity {
        MachineIdentity::register(
            MachineIdentityId::from_uuid(Uuid::nil()),
            OrganizationId::from_uuid(Uuid::nil()),
            DisplayName::parse("CI runner").unwrap(),
        )
    }

    #[test]
    fn token_lifecycle() {
        let mut identity = identity();
        assert!(!identity.token_valid(Timestamp::from_secs(1)));
        identity
            .issue_token(
                SecretDigest::from_bytes([0x11; 32]),
                Timestamp::from_secs(100),
            )
            .unwrap();
        assert!(identity.token_valid(Timestamp::from_secs(99)));
        assert!(!identity.token_valid(Timestamp::from_secs(100)));
        assert_eq!(
            identity.token().unwrap().digest(),
            SecretDigest::from_bytes([0x11; 32])
        );
        identity.revoke_token();
        assert!(!identity.token_valid(Timestamp::from_secs(1)));
        assert!(!identity.is_revoked());
    }

    #[test]
    fn revoked_identity_rejects_new_tokens() {
        let mut identity = identity();
        identity.revoke(Timestamp::from_secs(5));
        assert!(identity.is_revoked());
        assert_eq!(
            identity.issue_token(
                SecretDigest::from_bytes([0x22; 32]),
                Timestamp::from_secs(100)
            ),
            Err(crate::error::DomainError::InvalidTransition {
                entity: "machine identity",
                from: "revoked",
                action: "issue token"
            })
        );
        identity.revoke(Timestamp::from_secs(6));
        assert_eq!(identity.revoked_at(), Some(Timestamp::from_secs(5)));
    }
}
