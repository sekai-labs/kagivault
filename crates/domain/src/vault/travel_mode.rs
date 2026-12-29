//! Travel Mode state.
//!
//! When Travel Mode is enabled, the server withholds non-`travel_safe` vaults
//! and collections from sync responses. Because client devices cannot be
//! cryptographically proven erased, the client records an explicit purge
//! acknowledgement.

use crate::ids::AccountId;
use crate::time::Timestamp;

/// Account-level Travel Mode state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TravelModeState {
    pub account_id: AccountId,
    pub enabled: bool,
    pub client_purge_acknowledged_at: Option<Timestamp>,
    pub updated_at: Timestamp,
}
