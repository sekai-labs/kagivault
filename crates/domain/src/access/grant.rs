//! Access-layer grant metadata (cryptographic key grants live in Vault).

use crate::ids::{AccountId, CollectionId, OrganizationId};
use crate::time::Timestamp;

/// Non-cryptographic access-grant metadata linking a principal to a collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectionAccessGrant {
    pub organization_id: OrganizationId,
    pub collection_id: CollectionId,
    pub account_id: AccountId,
    pub can_write: bool,
    pub granted_at: Timestamp,
}
