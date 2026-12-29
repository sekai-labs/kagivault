//! Client-side OPAQUE + KDF orchestration for registration and login.
//!
//! Keeps master password, Secret Key, and derived keys strictly in client
//! memory and emits only `kagivault-protocol` DTOs.

use core::fmt;

use kagivault_crypto::opaque::{OpaqueClientLogin, OpaqueClientRegistration, OpaqueError};
use kagivault_crypto::{PasswordError, signing_public_key};
use kagivault_protocol::auth::{
    DeviceDescriptor, KeyBundle, LoginFinishRequest, LoginStartRequest, RegistrationFinishRequest,
    RegistrationStartRequest,
};
use kagivault_protocol::{OpaqueMessage, PublicKey, Salt, SecretString, Signature};
use rand::CryptoRng;

use crate::kdf::{DerivedCredentials, KdfInput};

/// Client auth orchestration error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthError {
    /// KDF failed (e.g. empty password).
    Kdf(PasswordError),
    /// OPAQUE protocol operation failed.
    Opaque(OpaqueError),
}

impl From<PasswordError> for ClientAuthError {
    fn from(e: PasswordError) -> Self {
        Self::Kdf(e)
    }
}

impl From<OpaqueError> for ClientAuthError {
    fn from(e: OpaqueError) -> Self {
        Self::Opaque(e)
    }
}

impl fmt::Display for ClientAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kdf(e) => write!(f, "kdf error: {e}"),
            Self::Opaque(e) => write!(f, "opaque error: {e}"),
        }
    }
}

impl core::error::Error for ClientAuthError {}

/// In-flight client registration state.
pub struct PendingRegistration {
    creds: DerivedCredentials,
    salt: [u8; 16],
    opaque: OpaqueClientRegistration,
}

impl fmt::Debug for PendingRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingRegistration(<redacted>)")
    }
}

impl PendingRegistration {
    /// Derives client credentials and starts OPAQUE registration.
    pub fn start(
        rng: &mut impl CryptoRng,
        input: &KdfInput,
        invitation_token: String,
    ) -> Result<(Self, RegistrationStartRequest), ClientAuthError> {
        let creds = input.derive()?;
        let (opaque, req_bytes) = OpaqueClientRegistration::start(rng, creds.auth_credential())?;
        Ok((
            Self {
                creds,
                salt: input.salt(),
                opaque,
            },
            RegistrationStartRequest {
                invitation_token: SecretString::new(invitation_token),
                credential_request: OpaqueMessage::new(req_bytes),
            },
        ))
    }

    /// Completes OPAQUE registration and builds the `RegistrationFinishRequest`.
    pub fn finish(
        self,
        rng: &mut impl CryptoRng,
        server_response: &[u8],
        agreement_public_key: [u8; 32],
        signing_seed: &[u8; 32],
    ) -> Result<(DerivedCredentials, RegistrationFinishRequest), ClientAuthError> {
        let upload = self
            .opaque
            .finish(rng, self.creds.auth_credential(), server_response)?;
        let signing_pub = signing_public_key(signing_seed);
        let mut bundle_bytes = Vec::with_capacity(64);
        bundle_bytes.extend_from_slice(&agreement_public_key);
        bundle_bytes.extend_from_slice(&signing_pub);
        let sig = kagivault_crypto::sign(signing_seed, &bundle_bytes);
        Ok((
            self.creds,
            RegistrationFinishRequest {
                credential_record: OpaqueMessage::new(upload),
                key_bundle: KeyBundle {
                    agreement_public_key: PublicKey::new(agreement_public_key),
                    signing_public_key: PublicKey::new(signing_pub),
                    signature: Signature::new(sig),
                },
                account_salt: Some(Salt::new(self.salt)),
            },
        ))
    }
}

/// In-flight client login state.
pub struct PendingLogin {
    creds: DerivedCredentials,
    opaque: OpaqueClientLogin,
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingLogin(<redacted>)")
    }
}

impl PendingLogin {
    /// Derives client credentials and starts OPAQUE login.
    pub fn start(
        rng: &mut impl CryptoRng,
        email: String,
        input: &KdfInput,
    ) -> Result<(Self, LoginStartRequest), ClientAuthError> {
        let creds = input.derive()?;
        let (opaque, req_bytes) = OpaqueClientLogin::start(rng, creds.auth_credential())?;
        Ok((
            Self { creds, opaque },
            LoginStartRequest {
                email,
                credential_request: OpaqueMessage::new(req_bytes),
            },
        ))
    }

    /// Completes OPAQUE login and returns `(DerivedCredentials, LoginFinishRequest)`.
    pub fn finish(
        self,
        rng: &mut impl CryptoRng,
        server_response: &[u8],
        device: DeviceDescriptor,
    ) -> Result<(DerivedCredentials, LoginFinishRequest), ClientAuthError> {
        let (fin_bytes, _session_key) =
            self.opaque
                .finish(rng, self.creds.auth_credential(), server_response)?;
        Ok((
            self.creds,
            LoginFinishRequest {
                credential_finalization: OpaqueMessage::new(fin_bytes),
                device,
            },
        ))
    }
}
