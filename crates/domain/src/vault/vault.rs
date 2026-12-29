//! Personal vault aggregate.

use crate::identity::credential::OpaqueRecord;
use crate::ids::{AccountId, VaultId};
use crate::time::Timestamp;

/// A user's personal vault. The server stores only the Account-Key-wrapped
/// vault key and never has the plaintext vault key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonalVault {
    id: VaultId,
    account_id: AccountId,
    wrapped_vault_key: OpaqueRecord,
    key_version: u32,
    travel_safe: bool,
    created_at: Timestamp,
}

impl PersonalVault {
    #[must_use]
    pub const fn create(
        id: VaultId,
        account_id: AccountId,
        wrapped_vault_key: OpaqueRecord,
        key_version: u32,
        travel_safe: bool,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            account_id,
            wrapped_vault_key,
            key_version,
            travel_safe,
            created_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> VaultId {
        self.id
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub fn wrapped_vault_key(&self) -> &OpaqueRecord {
        &self.wrapped_vault_key
    }

    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    #[must_use]
    pub const fn is_travel_safe(&self) -> bool {
        self.travel_safe
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn set_travel_safe(&mut self, safe: bool) {
        self.travel_safe = safe;
    }
}
