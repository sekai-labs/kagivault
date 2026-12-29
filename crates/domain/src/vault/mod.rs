//! Vault bounded context: personal vaults, collections, items, attachments,
//! key grants, rekey state, and Travel Mode.

pub mod attachment;
pub mod collection;
pub mod item;
pub mod key_grant;
pub mod rekey;
pub mod travel_mode;
#[allow(clippy::module_inception)]
pub mod vault;

pub use attachment::Attachment;
pub use collection::Collection;
pub use item::{ItemScope, ItemState, VaultItem};
pub use key_grant::KeyGrant;
pub use rekey::{RekeyRequest, RekeyState};
pub use travel_mode::TravelModeState;
pub use vault::PersonalVault;
