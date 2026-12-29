//! HPKE `mode_base` key grants: X25519, HKDF-SHA256, ChaCha20-Poly1305.
//!
//! RFC 9180 ciphersuite `0x0020 / 0x0001 / 0x0003`. The associated data is
//! empty; the grant payload and its signature bind the context.

use core::fmt;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable, setup_receiver, setup_sender_with_rng};

/// Size of an encapsulated key.
pub const ENCAPPED_KEY_LEN: usize = 32;
/// Size of a Poly1305 tag.
pub const HPKE_TAG_LEN: usize = 16;

/// HPKE grant failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// The recipient public key, secret key, or encapsulated key is invalid.
    InvalidKey,
    /// Sealing failed.
    SealFailed,
    /// Opening failed. Key, context, ciphertext, or tag is wrong.
    OpenFailed,
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid grant key"),
            Self::SealFailed => f.write_str("grant sealing failed"),
            Self::OpenFailed => f.write_str("grant opening failed"),
        }
    }
}

impl core::error::Error for GrantError {}

/// Seals `plaintext` to an X25519 recipient, returning the encapsulated key and
/// `ciphertext || tag`.
pub fn seal_grant<R: CryptoRng>(
    rng: &mut R,
    recipient_public_key: &[u8; 32],
    info: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ENCAPPED_KEY_LEN], Vec<u8>), GrantError> {
    let public_key = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(recipient_public_key)
        .map_err(|_| GrantError::InvalidKey)?;
    let (encapped, mut context) = setup_sender_with_rng::<
        ChaCha20Poly1305,
        HkdfSha256,
        X25519HkdfSha256,
    >(&OpModeS::Base, &public_key, info, rng)
    .map_err(|_| GrantError::SealFailed)?;

    let mut buffer = plaintext.to_vec();
    let tag = context
        .seal_inout_detached(buffer.as_mut_slice().into(), b"")
        .map_err(|_| GrantError::SealFailed)?;
    buffer.extend_from_slice(tag.to_bytes().as_slice());

    let encapped_bytes = encapped.to_bytes();
    let encapped_array = <[u8; ENCAPPED_KEY_LEN]>::try_from(encapped_bytes.as_slice())
        .map_err(|_| GrantError::InvalidKey)?;
    Ok((encapped_array, buffer))
}

/// Opens a grant with the recipient X25519 secret key.
pub fn open_grant(
    recipient_secret_key: &[u8; 32],
    encapped_key: &[u8; ENCAPPED_KEY_LEN],
    info: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, GrantError> {
    if envelope.len() < HPKE_TAG_LEN {
        return Err(GrantError::OpenFailed);
    }
    let secret_key = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(recipient_secret_key)
        .map_err(|_| GrantError::InvalidKey)?;
    let encapped = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(encapped_key)
        .map_err(|_| GrantError::InvalidKey)?;
    let mut context = setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &secret_key,
        &encapped,
        info,
    )
    .map_err(|_| GrantError::OpenFailed)?;

    let split = envelope.len() - HPKE_TAG_LEN;
    let (ciphertext, tag_bytes) = envelope.split_at(split);
    let tag = hpke::aead::AeadTag::<ChaCha20Poly1305>::from_bytes(tag_bytes)
        .map_err(|_| GrantError::OpenFailed)?;
    let mut buffer = ciphertext.to_vec();
    context
        .open_inout_detached(buffer.as_mut_slice().into(), b"", &tag)
        .map_err(|_| GrantError::OpenFailed)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asymmetric::{AgreementKeyPair, PUBLIC_KEY_LEN};
    use core::convert::Infallible;

    use hpke::rand_core::{TryCryptoRng, TryRng};

    /// Deterministic RNG for tests only.
    struct TestRng(u64);

    impl TryRng for TestRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            Ok(z ^ (z >> 31))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for TestRng {}

    fn recipient() -> (AgreementKeyPair, [u8; PUBLIC_KEY_LEN]) {
        let keypair = AgreementKeyPair::from_secret([0x39; 32]);
        let public = keypair.public_key();
        (keypair, public)
    }

    #[test]
    fn round_trips_and_binds_context() {
        let (_, public) = recipient();
        let info = b"kagivault/hpke-grant/v1|context";
        let plaintext = b"wrapped collection key";

        let (encapped, sealed) = seal_grant(&mut TestRng(1), &public, info, plaintext).unwrap();
        assert_eq!(
            open_grant(&[0x39; 32], &encapped, info, &sealed).unwrap(),
            plaintext
        );

        // A different info yields a different context.
        assert_eq!(
            open_grant(&[0x39; 32], &encapped, b"other", &sealed),
            Err(GrantError::OpenFailed)
        );
        // A different recipient cannot open it.
        assert_eq!(
            open_grant(&[0x40; 32], &encapped, info, &sealed),
            Err(GrantError::OpenFailed)
        );
        // Ciphertext and tag tampering fail.
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert_eq!(
            open_grant(&[0x39; 32], &encapped, info, &tampered),
            Err(GrantError::OpenFailed)
        );
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            open_grant(&[0x39; 32], &encapped, info, &tampered),
            Err(GrantError::OpenFailed)
        );
        assert_eq!(
            open_grant(&[0x39; 32], &encapped, info, &sealed[..3]),
            Err(GrantError::OpenFailed)
        );
    }

    fn hex(input: &str) -> Vec<u8> {
        let digits: Vec<u8> = input.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn array32(input: &str) -> [u8; 32] {
        hex(input).try_into().unwrap()
    }

    struct FixedRng {
        seed: Vec<u8>,
        used: bool,
    }

    impl TryRng for FixedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            assert!(!self.used && dst.len() == self.seed.len());
            self.used = true;
            dst.copy_from_slice(&self.seed);
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    #[test]
    fn matches_rfc9180_a21_base_setup() {
        // RFC 9180 §A.2.1: X25519 / HKDF-SHA256 / ChaCha20Poly1305, base mode.
        let pk_rm = array32("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
        let ikm_e = hex("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let pk_em = hex("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let aad = hex("436f756e742d30");
        let plaintext = hex("4265617574792069732074727574682c20747275746820626561757479");
        let expected = hex(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db             21993c62ce81883d2dd1b51a28",
        );

        let mut rng = FixedRng {
            seed: ikm_e,
            used: false,
        };
        let public_key = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&pk_rm).unwrap();
        let (encapped, mut context) = setup_sender_with_rng::<
            ChaCha20Poly1305,
            HkdfSha256,
            X25519HkdfSha256,
        >(&OpModeS::Base, &public_key, &info, &mut rng)
        .unwrap();
        assert_eq!(encapped.to_bytes().as_slice(), pk_em.as_slice());

        let mut sealed = plaintext;
        let tag = context
            .seal_inout_detached(sealed.as_mut_slice().into(), &aad)
            .unwrap();
        sealed.extend_from_slice(tag.to_bytes().as_slice());
        assert_eq!(sealed, expected);
    }

    #[test]
    fn sealing_is_randomized() {
        let (_, public) = recipient();
        let first = seal_grant(&mut TestRng(1), &public, b"info", b"pt").unwrap();
        let second = seal_grant(&mut TestRng(2), &public, b"info", b"pt").unwrap();
        assert_ne!(first.0, second.0);
        assert_ne!(first.1, second.1);
    }
}
