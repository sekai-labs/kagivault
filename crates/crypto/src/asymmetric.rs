//! X25519 key agreement and Ed25519 signatures.
//!
//! Secret keys are owned by these types and zeroized on drop by the provider
//! crates. No `Debug` implementation prints key bytes.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};

/// Length of an X25519 or Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an X25519 secret key or Ed25519 seed.
pub const SECRET_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// Asymmetric operation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// A key or signature had the wrong length or invalid encoding.
    InvalidKey,
    /// Signature verification failed.
    InvalidSignature,
    /// X25519 produced the all-zero shared secret.
    NonContributory,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid key encoding"),
            Self::InvalidSignature => f.write_str("invalid signature"),
            Self::NonContributory => f.write_str("non-contributory key exchange"),
        }
    }
}

impl core::error::Error for KeyError {}

/// An X25519 static key pair.
pub struct AgreementKeyPair {
    secret: StaticSecret,
}

impl AgreementKeyPair {
    /// Builds a key pair from a 32-byte secret.
    #[must_use]
    pub fn from_secret(secret: [u8; SECRET_KEY_LEN]) -> Self {
        Self {
            secret: StaticSecret::from(secret),
        }
    }

    /// Returns the public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// Computes a shared secret, rejecting the all-zero output.
    pub fn agree(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<[u8; 32], KeyError> {
        let shared = self
            .secret
            .diffie_hellman(&PublicKey::from(*peer))
            .to_bytes();
        if shared.iter().all(|byte| *byte == 0) {
            return Err(KeyError::NonContributory);
        }
        Ok(shared)
    }
}

impl fmt::Debug for AgreementKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgreementKeyPair(<redacted>)")
    }
}

/// Signs `message` with a 32-byte Ed25519 seed.
pub fn sign(seed: &[u8; SECRET_KEY_LEN], message: &[u8]) -> [u8; SIGNATURE_LEN] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Returns the public key for an Ed25519 seed.
#[must_use]
pub fn signing_public_key(seed: &[u8; SECRET_KEY_LEN]) -> [u8; PUBLIC_KEY_LEN] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Verifies a pure Ed25519 signature over exactly `message`.
pub fn verify(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), KeyError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| KeyError::InvalidKey)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| KeyError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(input: &str) -> Vec<u8> {
        let digits: Vec<u8> = input.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn array<const N: usize>(input: &str) -> [u8; N] {
        hex(input).try_into().unwrap()
    }

    #[test]
    fn x25519_matches_rfc7748_vector() {
        // RFC 7748 §6.1.
        let alice = AgreementKeyPair::from_secret(array(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let bob = AgreementKeyPair::from_secret(array(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        assert_eq!(
            alice.public_key(),
            array("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob.public_key(),
            array("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let expected: [u8; 32] =
            array("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(alice.agree(&bob.public_key()).unwrap(), expected);
        assert_eq!(bob.agree(&alice.public_key()).unwrap(), expected);
    }

    #[test]
    fn x25519_rejects_all_zero_shared_secret() {
        let key = AgreementKeyPair::from_secret([7u8; 32]);
        assert_eq!(key.agree(&[0u8; 32]), Err(KeyError::NonContributory));
    }

    #[test]
    fn ed25519_matches_rfc8032_test_1() {
        // RFC 8032 §7.1 test 1: empty message.
        let seed = array("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public = signing_public_key(&seed);
        assert_eq!(
            public,
            array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let signature = sign(&seed, b"");
        assert_eq!(
            signature,
            array(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        verify(&public, b"", &signature).unwrap();
        assert_eq!(
            verify(&public, b"x", &signature),
            Err(KeyError::InvalidSignature)
        );
    }
}
