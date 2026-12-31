//! Cryptographic port implementations backed by `kagivault-crypto` and `sha2`.

use kagivault_application::ports::{
    CryptoPortError, EnvelopeValidatorPort, FactorCipherPort, GrantVerifierPort,
    KeyBundleVerifierPort, OpaqueLoginStart, OpaqueServerPort, TokenHasher,
};
use kagivault_crypto::envelope::Flags;
use kagivault_crypto::labels::{signature_input_len, write_signature_input};
use kagivault_crypto::{
    Header, KeyId, ObjectId, OpaqueServer, Purpose, ScopeId, factor_kek, open, seal, verify,
};
use kagivault_domain::SecretDigest;
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};

use crate::secret::SecretBytes;

/// SHA-256 token and material digesting port.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256TokenHasher;

impl TokenHasher for Sha256TokenHasher {
    fn sha256(&self, input: &[u8]) -> SecretDigest {
        let mut hasher = Sha256::new();
        hasher.update(input);
        let digest: [u8; 32] = hasher.finalize().into();
        SecretDigest::from_bytes(digest)
    }
}

/// `kagivault-crypto` OPAQUE server adapter.
#[derive(Debug)]
pub struct CryptoOpaqueServer {
    inner: OpaqueServer,
}

impl CryptoOpaqueServer {
    /// Generates a new OPAQUE server setup using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoPortError> {
        let mut rng = rand::rng();
        Ok(Self {
            inner: OpaqueServer::generate(&mut rng),
        })
    }

    /// Restores an OPAQUE server setup from serialized bytes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoPortError> {
        OpaqueServer::deserialize(bytes)
            .map(|inner| Self { inner })
            .map_err(|_| CryptoPortError::InvalidInput)
    }

    /// Serializes the OPAQUE server setup for durable secret storage.
    ///
    /// The output is secret and must be written only to a protected location.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.inner.serialize()
    }
}

impl OpaqueServerPort for CryptoOpaqueServer {
    fn registration_start(
        &self,
        credential_identifier: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError> {
        self.inner
            .registration_start(credential_identifier, request)
            .map(|r| r.response)
            .map_err(|_| CryptoPortError::InvalidInput)
    }

    fn registration_finish(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoPortError> {
        OpaqueServer::registration_finish(upload).map_err(|_| CryptoPortError::InvalidInput)
    }

    fn login_start(
        &self,
        credential_identifier: &[u8],
        password_file: Option<&[u8]>,
        request: &[u8],
    ) -> Result<OpaqueLoginStart, CryptoPortError> {
        let mut rng = rand::rng();
        self.inner
            .login_start(&mut rng, credential_identifier, password_file, request)
            .map(|res| OpaqueLoginStart {
                response: res.response,
                state: res.state,
            })
            .map_err(|_| CryptoPortError::InvalidInput)
    }

    fn login_finish(&self, state: &[u8], finalization: &[u8]) -> Result<(), CryptoPortError> {
        OpaqueServer::login_finish(state, finalization)
            .map(|_| ())
            .map_err(|_| CryptoPortError::Failed)
    }
}

/// Deployment-key encryption for server-held second factors (never user keys).
#[derive(Debug)]
pub struct CryptoFactorCipher {
    master_key: SecretBytes<32>,
    server_key_id: [u8; 16],
}

impl CryptoFactorCipher {
    /// Creates a factor cipher from the deployment's 256-bit master key.
    #[must_use]
    pub const fn new(master_key: SecretBytes<32>, server_key_id: [u8; 16]) -> Self {
        Self {
            master_key,
            server_key_id,
        }
    }
}

impl FactorCipherPort for CryptoFactorCipher {
    fn encrypt_factor(
        &self,
        key_version: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError> {
        let key = factor_kek(self.master_key.expose(), &self.server_key_id);
        let mut nonce = [0u8; 24];
        SysRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| CryptoPortError::Failed)?;
        let header = Header::new(
            Purpose::ServerFactor,
            Flags::FINAL,
            KeyId::from_bytes(self.server_key_id),
            ScopeId::from_bytes([0u8; 16]),
            ObjectId::from_bytes([0u8; 16]),
            key_version,
            0,
            nonce,
        )
        .map_err(|_| CryptoPortError::InvalidInput)?;
        seal(&key, &header, plaintext).map_err(|_| CryptoPortError::Failed)
    }

    fn decrypt_factor(
        &self,
        _key_version: u32,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError> {
        let key = factor_kek(self.master_key.expose(), &self.server_key_id);
        open(&key, ciphertext).map_err(|_| CryptoPortError::Failed)
    }
}

/// Verifies client-signed Ed25519 key grants using `kagivault-crypto`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CryptoGrantVerifier;

impl GrantVerifierPort for CryptoGrantVerifier {
    fn verify_key_grant(
        &self,
        signer_public_key: &[u8; 32],
        signer_id: &[u8; 16],
        payload: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), CryptoPortError> {
        let mut sig_input = vec![0u8; signature_input_len(payload.len())];
        write_signature_input(Purpose::KeyGrant, signer_id, payload, &mut sig_input)
            .map_err(|_| CryptoPortError::InvalidInput)?;
        verify(signer_public_key, &sig_input, signature).map_err(|_| CryptoPortError::Failed)
    }
}

/// Verifies self-signed account public key bundles.
#[derive(Clone, Copy, Debug, Default)]
pub struct CryptoKeyBundleVerifier;

impl KeyBundleVerifierPort for CryptoKeyBundleVerifier {
    fn verify_key_bundle(
        &self,
        agreement_public_key: &[u8; 32],
        signing_public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), CryptoPortError> {
        let mut message = [0u8; 64];
        message[..32].copy_from_slice(agreement_public_key);
        message[32..].copy_from_slice(signing_public_key);
        verify(signing_public_key, &message, signature).map_err(|_| CryptoPortError::Failed)
    }
}

/// Validates `KGV1` envelope header framing and size without decrypting.
#[derive(Clone, Copy, Debug, Default)]
pub struct CryptoEnvelopeValidator;

impl EnvelopeValidatorPort for CryptoEnvelopeValidator {
    fn validate_envelope(&self, envelope: &[u8], max_bytes: usize) -> Result<(), CryptoPortError> {
        if envelope.len() > max_bytes || envelope.len() < kagivault_crypto::HEADER_LEN {
            return Err(CryptoPortError::InvalidInput);
        }
        Header::decode_prefix(envelope).map_err(|_| CryptoPortError::InvalidInput)?;
        Ok(())
    }
}
