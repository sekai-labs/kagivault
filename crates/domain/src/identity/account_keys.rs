//! Self-signed public account key bundle stored at registration.
//!
//! The server verifies and stores only public keys; private keys remain on the
//! client and are never transmitted.

use crate::ids::AccountId;
use crate::time::Timestamp;

/// Public keys bound to an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountPublicKeys {
    pub account_id: AccountId,
    pub agreement_public_key: [u8; 32],
    pub signing_public_key: [u8; 32],
    pub bundle_signature: [u8; 64],
    pub created_at: Timestamp,
}
