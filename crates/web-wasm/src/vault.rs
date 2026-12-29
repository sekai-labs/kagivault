//! Client-side vault decryption, password generation, and local search in WASM.

use kagivault_client::{
    ClientVaultError, DecryptedItemSummary, decrypt_item, generate_password, search_items,
};
use rand::CryptoRng;

use crate::IdentityApp;

impl IdentityApp {
    /// Decrypts a fetched vault item envelope inside WASM using `item_key`.
    pub fn decrypt_vault_item(
        &self,
        item_key: &[u8; 32],
        envelope: &[u8],
    ) -> Result<Vec<u8>, ClientVaultError> {
        decrypt_item(item_key, envelope)
    }

    /// Generates a random password client-side inside WASM.
    pub fn generate_password(&self, rng: &mut impl CryptoRng, len: usize, symbols: bool) -> String {
        generate_password(rng, len, symbols)
    }

    /// Searches decrypted items locally in WASM without server involvement.
    #[must_use]
    pub fn search<'a>(
        &self,
        items: &'a [DecryptedItemSummary],
        query: &str,
    ) -> Vec<&'a DecryptedItemSummary> {
        search_items(items, query)
    }
}
