//! XChaCha20-Poly1305 sealing and opening for `KGV1` envelopes.
//!
//! Provider: RustCrypto `chacha20poly1305` 0.11.0, using
//! [`XChaCha20Poly1305`]. The crate's ChaCha20+Poly1305 implementation was
//! reviewed by NCC Group in 2020, when the audited release line was `0.3.x`;
//! no audit of `0.11.0` exists. That version-coverage gap is recorded in
//! `docs/crypto-design.md`.
//!
//! The 92-byte header is the AEAD associated data and carries the 192-bit
//! nonce. Opening maps every framing, key, nonce, or tag failure to
//! [`AeadError::AuthenticationFailed`] so callers cannot distinguish them.

use core::fmt;

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};

use crate::envelope::{HEADER_LEN, Header, TAG_LEN};

/// Key length in bytes.
pub const KEY_LEN: usize = 32;

/// A 256-bit AEAD key.
///
/// Callers own key storage and zeroization; this crate never copies a key into
/// a long-lived buffer.
pub type AeadKey = [u8; KEY_LEN];

/// Failure to seal or open an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadError {
    /// Opening failed. The header, key, nonce, ciphertext, or tag is wrong.
    ///
    /// Deliberately does not distinguish the causes.
    AuthenticationFailed,
    /// A buffer to seal does not begin with a valid `KGV1` header.
    InvalidEnvelope,
    /// The message is too long for the AEAD length limits.
    MessageTooLarge,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => f.write_str("envelope authentication failed"),
            Self::InvalidEnvelope => f.write_str("invalid envelope header"),
            Self::MessageTooLarge => f.write_str("message too large for the AEAD"),
        }
    }
}

impl core::error::Error for AeadError {}

fn cipher(key: &AeadKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(*key))
}

/// Seals `plaintext`, returning `header || ciphertext || tag`.
pub fn seal(key: &AeadKey, header: &Header, plaintext: &[u8]) -> Result<Vec<u8>, AeadError> {
    let mut buffer = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    buffer.extend_from_slice(&header.encode());
    buffer.extend_from_slice(plaintext);
    seal_prefixed(key, &mut buffer)?;
    Ok(buffer)
}

/// Seals a buffer that already starts with the encoded header followed by
/// plaintext, in place, appending the tag.
///
/// The header bytes are authenticated as associated data. On error the buffer
/// may have been modified and must be discarded.
pub fn seal_prefixed(key: &AeadKey, buffer: &mut Vec<u8>) -> Result<(), AeadError> {
    if buffer.len() < HEADER_LEN {
        return Err(AeadError::InvalidEnvelope);
    }
    let header = Header::decode_prefix(buffer).map_err(|_| AeadError::InvalidEnvelope)?;
    let nonce = XNonce::from(header.nonce);
    let (aad, plaintext) = buffer.split_at_mut(HEADER_LEN);
    let tag = cipher(key)
        .encrypt_inout_detached(&nonce, aad, plaintext.into())
        .map_err(|_| AeadError::MessageTooLarge)?;
    buffer.extend_from_slice(tag.as_slice());
    Ok(())
}

/// Opens an envelope, returning the plaintext.
///
/// Copies the ciphertext body once; use [`open_in_place`] to avoid the copy.
pub fn open(key: &AeadKey, envelope: &[u8]) -> Result<Vec<u8>, AeadError> {
    if envelope.len() < HEADER_LEN + TAG_LEN {
        return Err(AeadError::AuthenticationFailed);
    }
    let header = Header::decode_prefix(envelope).map_err(|_| AeadError::AuthenticationFailed)?;
    let nonce = XNonce::from(header.nonce);
    let aad = &envelope[..HEADER_LEN];
    let plaintext_len = envelope.len() - HEADER_LEN - TAG_LEN;

    let mut body = envelope[HEADER_LEN..].to_vec();
    let (ciphertext, tag_bytes) = body.split_at_mut(plaintext_len);
    let tag = Tag::from(
        <[u8; TAG_LEN]>::try_from(&*tag_bytes).map_err(|_| AeadError::AuthenticationFailed)?,
    );
    cipher(key)
        .decrypt_inout_detached(&nonce, aad, ciphertext.into(), &tag)
        .map_err(|_| AeadError::AuthenticationFailed)?;
    body.truncate(plaintext_len);
    Ok(body)
}

/// Opens an envelope in place and returns the plaintext slice.
///
/// The header remains at the front of `envelope`; the plaintext occupies
/// `envelope[HEADER_LEN .. HEADER_LEN + plaintext.len()]`. On error the buffer
/// content is unspecified and must be discarded.
pub fn open_in_place<'a>(key: &AeadKey, envelope: &'a mut [u8]) -> Result<&'a [u8], AeadError> {
    if envelope.len() < HEADER_LEN + TAG_LEN {
        return Err(AeadError::AuthenticationFailed);
    }
    let header = Header::decode_prefix(envelope).map_err(|_| AeadError::AuthenticationFailed)?;
    let nonce = XNonce::from(header.nonce);
    let plaintext_len = envelope.len() - HEADER_LEN - TAG_LEN;
    let (aad, body) = envelope.split_at_mut(HEADER_LEN);
    let (ciphertext, tag_bytes) = body.split_at_mut(plaintext_len);
    let tag = Tag::from(
        <[u8; TAG_LEN]>::try_from(&*tag_bytes).map_err(|_| AeadError::AuthenticationFailed)?,
    );
    cipher(key)
        .decrypt_inout_detached(&nonce, aad, (&mut *ciphertext).into(), &tag)
        .map_err(|_| AeadError::AuthenticationFailed)?;
    Ok(&*ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{ChunkValidator, Flags, Purpose};
    use crate::ids::{KeyId, ObjectId, ScopeId};

    fn key() -> AeadKey {
        [0x42; KEY_LEN]
    }

    fn header_with(purpose: Purpose, flags: Flags, sequence: u64, nonce: [u8; 24]) -> Header {
        Header::new(
            purpose,
            flags,
            KeyId::from_bytes([0x11; 16]),
            ScopeId::from_bytes([0x22; 16]),
            ObjectId::from_bytes([0x33; 16]),
            7,
            sequence,
            nonce,
        )
        .unwrap()
    }

    fn header() -> Header {
        header_with(Purpose::ItemContent, Flags::FINAL, 0, [0x44; 24])
    }

    #[test]
    fn round_trips_every_aead_purpose() {
        for purpose in Purpose::ALL {
            if !purpose.is_aead() {
                continue;
            }
            let header = header_with(purpose, Flags::FINAL, 0, [0x44; 24]);
            let plaintext = b"vault item plaintext";
            let envelope = seal(&key(), &header, plaintext).unwrap();
            assert_eq!(envelope.len(), HEADER_LEN + plaintext.len() + TAG_LEN);
            assert_eq!(open(&key(), &envelope).unwrap(), plaintext);
        }
    }

    #[test]
    fn round_trips_empty_plaintext() {
        let envelope = seal(&key(), &header(), b"").unwrap();
        assert_eq!(envelope.len(), HEADER_LEN + TAG_LEN);
        assert_eq!(open(&key(), &envelope).unwrap(), b"");
    }

    #[test]
    fn open_in_place_returns_plaintext_slice() {
        let plaintext = b"zero copy";
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&header().encode());
        buffer.extend_from_slice(plaintext);
        seal_prefixed(&key(), &mut buffer).unwrap();
        let sealed = buffer.clone();
        assert_eq!(open(&key(), &sealed).unwrap(), plaintext);
        let opened = open_in_place(&key(), &mut buffer).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn every_header_byte_is_authenticated() {
        let envelope = seal(&key(), &header(), b"plaintext").unwrap();
        for offset in 0..HEADER_LEN {
            let mut tampered = envelope.clone();
            tampered[offset] ^= 0x01;
            assert_eq!(
                open(&key(), &tampered).unwrap_err(),
                AeadError::AuthenticationFailed,
                "header byte {offset} was not authenticated"
            );
        }
    }

    #[test]
    fn ciphertext_and_tag_tampering_fails() {
        let envelope = seal(&key(), &header(), b"plaintext").unwrap();
        let mut tampered = envelope.clone();
        tampered[HEADER_LEN] ^= 0x80;
        assert_eq!(
            open(&key(), &tampered).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        let mut tampered = envelope.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            open(&key(), &tampered).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        assert_eq!(
            open(&key(), &envelope[..envelope.len() - 1]).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        let mut extended = envelope.clone();
        extended.push(0x00);
        assert_eq!(
            open(&key(), &extended).unwrap_err(),
            AeadError::AuthenticationFailed
        );
    }

    #[test]
    fn wrong_key_and_wrong_header_context_fail() {
        let envelope = seal(&key(), &header(), b"plaintext").unwrap();
        assert_eq!(
            open(&[0x43; KEY_LEN], &envelope).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        // Same nonce and key, different sequence: the header is the context.
        let mut other = envelope.clone();
        other[60..68].copy_from_slice(&99u64.to_be_bytes());
        assert_eq!(
            open(&key(), &other).unwrap_err(),
            AeadError::AuthenticationFailed
        );
    }

    #[test]
    fn seal_rejects_non_aead_purpose() {
        let mut buffer = header().encode().to_vec();
        buffer[6] = Purpose::KeyGrant.as_u8();
        buffer.extend_from_slice(b"plaintext");
        assert_eq!(
            seal_prefixed(&key(), &mut buffer).unwrap_err(),
            AeadError::InvalidEnvelope
        );
        assert_eq!(
            open(&key(), &buffer).unwrap_err(),
            AeadError::AuthenticationFailed
        );
    }

    #[test]
    fn chunks_use_headers_and_sequence_validator() {
        let key = key();
        let first_header = header_with(Purpose::AttachmentChunk, Flags::NONE, 0, [0x01; 24]);
        let second_header = header_with(Purpose::AttachmentChunk, Flags::FINAL, 1, [0x02; 24]);
        let first = seal(&key, &first_header, b"first chunk").unwrap();
        let second = seal(&key, &second_header, b"second chunk").unwrap();

        let mut validator = ChunkValidator::new();
        for envelope in [&first, &second] {
            let (decoded, _) = Header::decode(envelope).unwrap();
            validator.accept(decoded.sequence, decoded.flags).unwrap();
        }
        validator.finish().unwrap();

        assert_eq!(open(&key, &first).unwrap(), b"first chunk");
        assert_eq!(open(&key, &second).unwrap(), b"second chunk");

        let mut wrong_sequence = second.clone();
        wrong_sequence[60..68].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            open(&key, &wrong_sequence).unwrap_err(),
            AeadError::AuthenticationFailed
        );
    }

    fn hex(input: &str) -> Vec<u8> {
        let digits: Vec<u8> = input.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn provider_matches_xchacha20_poly1305_test_vector() {
        // draft-irtf-cfrg-xchacha-03, Appendix A.1.
        let key = hex("808182838485868788898a8b8c8d8e8f\
             909192939495969798999a9b9c9d9e9f");
        let nonce = hex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ciphertext = hex("bd6d179d3e83d43b9576579493c0e939\
             572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39\
             ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e\
             3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13\
             b52e");
        let expected_tag = hex("c0875924c1c7987947deafd8780acf49");

        let cipher = XChaCha20Poly1305::new(&Key::from(
            <[u8; KEY_LEN]>::try_from(key.as_slice()).unwrap(),
        ));
        let nonce = XNonce::from(<[u8; 24]>::try_from(nonce.as_slice()).unwrap());
        let mut buffer = plaintext.to_vec();
        let tag = cipher
            .encrypt_inout_detached(&nonce, &aad, buffer.as_mut_slice().into())
            .unwrap();
        assert_eq!(buffer, expected_ciphertext);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        let tag = Tag::from(<[u8; TAG_LEN]>::try_from(expected_tag.as_slice()).unwrap());
        let mut decrypted = expected_ciphertext.clone();
        cipher
            .decrypt_inout_detached(&nonce, &aad, decrypted.as_mut_slice().into(), &tag)
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
