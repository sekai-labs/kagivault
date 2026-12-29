//! Client-side vault encryption, key wrapping, signed grants, local search,
//! password generation, and client-only export/import.

use core::fmt;

use kagivault_crypto::envelope::Flags;
use kagivault_crypto::labels::{
    grant_payload_len, hpke_info_len, signature_input_len, write_grant_payload, write_hpke_info,
    write_signature_input,
};
use kagivault_crypto::{
    AeadError, GrantBinding, GrantError, Header, KeyError, KeyId, ObjectId, Purpose, ScopeId, open,
    open_grant, seal, seal_grant, sign, verify,
};
use rand::CryptoRng;

/// Client vault operation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientVaultError {
    Aead(AeadError),
    Grant(GrantError),
    Key(KeyError),
    InvalidFormat,
}

impl From<AeadError> for ClientVaultError {
    fn from(e: AeadError) -> Self {
        Self::Aead(e)
    }
}

impl From<GrantError> for ClientVaultError {
    fn from(e: GrantError) -> Self {
        Self::Grant(e)
    }
}

impl From<KeyError> for ClientVaultError {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}

impl fmt::Display for ClientVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aead(e) => write!(f, "aead error: {e}"),
            Self::Grant(e) => write!(f, "grant error: {e}"),
            Self::Key(e) => write!(f, "key error: {e}"),
            Self::InvalidFormat => f.write_str("invalid vault format"),
        }
    }
}

impl core::error::Error for ClientVaultError {}

/// Wraps a 256-bit key under a parent wrapping key (`Purpose::KeyWrap` or
/// `Purpose::AccountKeyWrap`).
#[allow(clippy::too_many_arguments)]
pub fn wrap_key(
    rng: &mut impl CryptoRng,
    wrapping_key: &[u8; 32],
    purpose: Purpose,
    key_id: KeyId,
    scope_id: ScopeId,
    object_id: ObjectId,
    key_version: u32,
    target_key: &[u8; 32],
) -> Result<Vec<u8>, ClientVaultError> {
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);
    let header = Header::new(
        purpose,
        Flags::FINAL,
        key_id,
        scope_id,
        object_id,
        key_version,
        0,
        nonce,
    )
    .map_err(|_| ClientVaultError::InvalidFormat)?;
    Ok(seal(wrapping_key, &header, target_key)?)
}

/// Unwraps a 256-bit key from a `KGV1` envelope.
pub fn unwrap_key(wrapping_key: &[u8; 32], envelope: &[u8]) -> Result<[u8; 32], ClientVaultError> {
    let pt = open(wrapping_key, envelope)?;
    <[u8; 32]>::try_from(pt.as_slice()).map_err(|_| ClientVaultError::InvalidFormat)
}

/// Encrypts item plaintext under an item key (`Purpose::ItemContent`).
pub fn encrypt_item(
    rng: &mut impl CryptoRng,
    item_key: &[u8; 32],
    key_id: KeyId,
    scope_id: ScopeId,
    object_id: ObjectId,
    key_version: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, ClientVaultError> {
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);
    let header = Header::new(
        Purpose::ItemContent,
        Flags::FINAL,
        key_id,
        scope_id,
        object_id,
        key_version,
        0,
        nonce,
    )
    .map_err(|_| ClientVaultError::InvalidFormat)?;
    Ok(seal(item_key, &header, plaintext)?)
}

/// Decrypts item plaintext from a `KGV1` envelope.
pub fn decrypt_item(item_key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>, ClientVaultError> {
    Ok(open(item_key, envelope)?)
}

/// Seals a collection/environment key to a recipient X25519 public key via
/// HPKE and signs the grant payload with the grantor's Ed25519 seed.
pub fn create_signed_grant(
    rng: &mut impl CryptoRng,
    binding: &GrantBinding,
    granted_key: &[u8; 32],
    signer_id: &[u8; 16],
    signer_seed: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 64]), ClientVaultError> {
    let mut hpke_info = vec![0u8; hpke_info_len()];
    write_hpke_info(binding, &mut hpke_info).map_err(|_| ClientVaultError::InvalidFormat)?;

    let (encapped, sealed) =
        seal_grant(rng, &binding.recipient_public_key, &hpke_info, granted_key)?;
    // Store encapped_key || sealed_ciphertext_and_tag in grant payload's wrapped_key slot
    // so recipients have both pieces from one signed payload.
    let mut wrapped = Vec::with_capacity(encapped.len() + sealed.len());
    wrapped.extend_from_slice(&encapped);
    wrapped.extend_from_slice(&sealed);

    let mut payload = vec![0u8; grant_payload_len(wrapped.len())];
    write_grant_payload(binding, &wrapped, &mut payload)
        .map_err(|_| ClientVaultError::InvalidFormat)?;

    let mut sig_input = vec![0u8; signature_input_len(payload.len())];
    write_signature_input(Purpose::KeyGrant, signer_id, &payload, &mut sig_input)
        .map_err(|_| ClientVaultError::InvalidFormat)?;
    let sig = sign(signer_seed, &sig_input);
    Ok((payload, sig))
}

/// Verifies a signed grant payload and unwraps the granted key with the
/// recipient's X25519 secret key.
pub fn open_signed_grant(
    binding: &GrantBinding,
    signer_public_key: &[u8; 32],
    signer_id: &[u8; 16],
    payload: &[u8],
    signature: &[u8; 64],
    recipient_secret_key: &[u8; 32],
) -> Result<[u8; 32], ClientVaultError> {
    let mut sig_input = vec![0u8; signature_input_len(payload.len())];
    write_signature_input(Purpose::KeyGrant, signer_id, payload, &mut sig_input)
        .map_err(|_| ClientVaultError::InvalidFormat)?;
    verify(signer_public_key, &sig_input, signature)?;

    // Fixed header in grant_payload is 88 bytes (1+1+16+16+16+32+4+2); wrapped_key follows.
    const HEADER_LEN: usize = 88;
    if payload.len() < HEADER_LEN + 32 {
        return Err(ClientVaultError::InvalidFormat);
    }
    let wrapped = &payload[HEADER_LEN..];
    let encapped: [u8; 32] = wrapped[..32]
        .try_into()
        .map_err(|_| ClientVaultError::InvalidFormat)?;
    let ciphertext = &wrapped[32..];

    let mut hpke_info = vec![0u8; hpke_info_len()];
    write_hpke_info(binding, &mut hpke_info).map_err(|_| ClientVaultError::InvalidFormat)?;
    let pt = open_grant(recipient_secret_key, &encapped, &hpke_info, ciphertext)?;
    <[u8; 32]>::try_from(pt.as_slice()).map_err(|_| ClientVaultError::InvalidFormat)
}

/// Client-only password generator.
#[must_use]
pub fn generate_password(rng: &mut impl CryptoRng, length: usize, include_symbols: bool) -> String {
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}";
    let alphabet: Vec<u8> = if include_symbols {
        ALNUM.iter().chain(SYMBOLS.iter()).copied().collect()
    } else {
        ALNUM.to_vec()
    };
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        let mut buf = [0u8; 4];
        rng.fill_bytes(&mut buf);
        let idx = (u32::from_le_bytes(buf) as usize) % alphabet.len();
        out.push(alphabet[idx] as char);
    }
    out
}

/// Client-only decrypted item summary for local search & export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedItemSummary {
    pub title: String,
    pub origin: Option<String>,
}

/// Client-only case-insensitive search over decrypted items.
#[must_use]
pub fn search_items<'a>(
    items: &'a [DecryptedItemSummary],
    query: &str,
) -> Vec<&'a DecryptedItemSummary> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return items.iter().collect();
    }
    items
        .iter()
        .filter(|item| {
            item.title.to_ascii_lowercase().contains(&q)
                || item
                    .origin
                    .as_deref()
                    .is_some_and(|o| o.to_ascii_lowercase().contains(&q))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;
    use kagivault_crypto::AgreementKeyPair;
    use kagivault_crypto::asymmetric::signing_public_key;
    use rand::{TryCryptoRng, TryRng};

    struct TestRng(u64);
    impl TryRng for TestRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            Ok(self.0)
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dest.chunks_mut(8) {
                let b = self.try_next_u64()?.to_le_bytes();
                let n = chunk.len();
                chunk.copy_from_slice(&b[..n]);
            }
            Ok(())
        }
    }
    impl TryCryptoRng for TestRng {}

    #[test]
    fn wrap_encrypt_and_signed_grant_round_trip() {
        let mut rng = TestRng(0x1234);
        let kek = [0x11; 32];
        let item_key = [0x22; 32];
        let wrapped = wrap_key(
            &mut rng,
            &kek,
            Purpose::KeyWrap,
            KeyId::from_bytes([1; 16]),
            ScopeId::from_bytes([2; 16]),
            ObjectId::from_bytes([3; 16]),
            1,
            &item_key,
        )
        .unwrap();
        assert_eq!(unwrap_key(&kek, &wrapped).unwrap(), item_key);

        let ct = encrypt_item(
            &mut rng,
            &item_key,
            KeyId::from_bytes([1; 16]),
            ScopeId::from_bytes([2; 16]),
            ObjectId::from_bytes([3; 16]),
            1,
            b"secret-note",
        )
        .unwrap();
        assert_eq!(decrypt_item(&item_key, &ct).unwrap(), b"secret-note");

        let recipient = AgreementKeyPair::from_secret([0x44; 32]);
        let signer_seed = [0x55; 32];
        let signer_id = [0x66; 16];
        let binding = GrantBinding {
            purpose: Purpose::KeyGrant,
            scope_id: ScopeId::from_bytes([2; 16]),
            object_id: ObjectId::from_bytes([3; 16]),
            key_id: KeyId::from_bytes([1; 16]),
            recipient_public_key: recipient.public_key(),
            key_version: 1,
        };
        let (payload, sig) =
            create_signed_grant(&mut rng, &binding, &item_key, &signer_id, &signer_seed).unwrap();
        let opened = open_signed_grant(
            &binding,
            &signing_public_key(&signer_seed),
            &signer_id,
            &payload,
            &sig,
            &[0x44; 32],
        )
        .unwrap();
        assert_eq!(opened, item_key);
    }

    #[test]
    fn client_generator_and_search_work() {
        let mut rng = TestRng(0x5678);
        let pw = generate_password(&mut rng, 20, true);
        assert_eq!(pw.len(), 20);

        let items = vec![
            DecryptedItemSummary {
                title: "GitHub".to_owned(),
                origin: Some("https://github.com".to_owned()),
            },
            DecryptedItemSummary {
                title: "Bank".to_owned(),
                origin: Some("https://bank.example".to_owned()),
            },
        ];
        assert_eq!(search_items(&items, "git").len(), 1);
    }
}
