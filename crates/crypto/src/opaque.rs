//! OPAQUE (RFC 9807) server-side registration and login.
//!
//! Suite: OPRF Ristretto255, 3DH over Ristretto255 with SHA-512, identity key
//! stretcher. The client applies Argon2id exactly once before OPAQUE, so the
//! protocol's own KSF must not stretch again.

use core::fmt;

use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    RegistrationRequest, RegistrationResponse, RegistrationUpload, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup, ksf::Identity, rand::CryptoRng,
};
use sha2::Sha512;

/// OPAQUE ciphersuite for Kagivault.
#[derive(Debug)]
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, Sha512>;
    type Ksf = Identity;
}

/// OPAQUE protocol failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpaqueError {
    /// A message, state, or server setup could not be decoded.
    Deserialization,
    /// The registration request was rejected.
    RegistrationFailed,
    /// The login request was rejected.
    LoginStartFailed,
    /// The client proof was rejected.
    LoginFailed,
}

impl fmt::Display for OpaqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deserialization => f.write_str("invalid OPAQUE encoding"),
            Self::RegistrationFailed => f.write_str("OPAQUE registration failed"),
            Self::LoginStartFailed => f.write_str("OPAQUE login start failed"),
            Self::LoginFailed => f.write_str("OPAQUE login failed"),
        }
    }
}

impl core::error::Error for OpaqueError {}

/// Server response to a registration start. OPAQUE registration keeps no
/// server-side state between the two calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationStart {
    /// Response returned to the client.
    pub response: Vec<u8>,
}

/// Server login state to persist between the two login calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginStart {
    /// Response returned to the client.
    pub response: Vec<u8>,
    /// State persisted until the client sends its finalization.
    pub state: Vec<u8>,
}

/// The deployment's OPAQUE server setup.
pub struct OpaqueServer {
    setup: ServerSetup<Suite>,
}

impl fmt::Debug for OpaqueServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueServer(<redacted>)")
    }
}

impl OpaqueServer {
    /// Generates a new server setup from a CSPRNG.
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self {
            setup: ServerSetup::new(rng),
        }
    }

    /// Serializes the setup for durable storage. The output is secret.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.setup.serialize().to_vec()
    }

    /// Restores a setup from durable storage.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, OpaqueError> {
        ServerSetup::deserialize(bytes)
            .map(|setup| Self { setup })
            .map_err(|_| OpaqueError::Deserialization)
    }

    /// Starts registration for a credential identifier (the account id bytes).
    pub fn registration_start(
        &self,
        credential_identifier: &[u8],
        request: &[u8],
    ) -> Result<RegistrationStart, OpaqueError> {
        let request = RegistrationRequest::<Suite>::deserialize(request)
            .map_err(|_| OpaqueError::Deserialization)?;
        let result =
            ServerRegistration::<Suite>::start(&self.setup, request, credential_identifier)
                .map_err(|_| OpaqueError::RegistrationFailed)?;
        Ok(RegistrationStart {
            response: result.message.serialize().to_vec(),
        })
    }

    /// Completes registration and returns the password file to store.
    pub fn registration_finish(upload: &[u8]) -> Result<Vec<u8>, OpaqueError> {
        let upload = RegistrationUpload::<Suite>::deserialize(upload)
            .map_err(|_| OpaqueError::Deserialization)?;
        Ok(ServerRegistration::<Suite>::finish(upload)
            .serialize()
            .to_vec())
    }

    /// Starts login. `password_file` is `None` for an unknown account, which
    /// produces an indistinguishable fake response.
    pub fn login_start(
        &self,
        rng: &mut impl CryptoRng,
        credential_identifier: &[u8],
        password_file: Option<&[u8]>,
        request: &[u8],
    ) -> Result<LoginStart, OpaqueError> {
        let password_file = password_file
            .map(ServerRegistration::<Suite>::deserialize)
            .transpose()
            .map_err(|_| OpaqueError::Deserialization)?;
        let request = CredentialRequest::<Suite>::deserialize(request)
            .map_err(|_| OpaqueError::Deserialization)?;
        let result = ServerLogin::start(
            rng,
            &self.setup,
            password_file,
            request,
            credential_identifier,
            ServerLoginParameters::default(),
        )
        .map_err(|_| OpaqueError::LoginStartFailed)?;
        Ok(LoginStart {
            response: result.message.serialize().to_vec(),
            state: result.state.serialize().to_vec(),
        })
    }

    /// Finishes login and returns the OPAQUE session key on success.
    pub fn login_finish(state: &[u8], finalization: &[u8]) -> Result<Vec<u8>, OpaqueError> {
        let state =
            ServerLogin::<Suite>::deserialize(state).map_err(|_| OpaqueError::Deserialization)?;
        let finalization = CredentialFinalization::<Suite>::deserialize(finalization)
            .map_err(|_| OpaqueError::Deserialization)?;
        let result = state
            .finish(finalization, ServerLoginParameters::default())
            .map_err(|_| OpaqueError::LoginFailed)?;
        Ok(result.session_key.to_vec())
    }
}

/// Client-side OPAQUE registration state.
pub struct OpaqueClientRegistration {
    state: ClientRegistration<Suite>,
}

impl fmt::Debug for OpaqueClientRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueClientRegistration(<redacted>)")
    }
}

impl OpaqueClientRegistration {
    /// Starts OPAQUE registration with `auth_credential`, returning `(state, request_bytes)`.
    pub fn start(
        rng: &mut impl CryptoRng,
        auth_credential: &[u8],
    ) -> Result<(Self, Vec<u8>), OpaqueError> {
        let res = ClientRegistration::<Suite>::start(rng, auth_credential)
            .map_err(|_| OpaqueError::RegistrationFailed)?;
        Ok((Self { state: res.state }, res.message.serialize().to_vec()))
    }

    /// Finishes OPAQUE registration from the server's `response_bytes`, returning `upload_bytes`.
    pub fn finish(
        self,
        rng: &mut impl CryptoRng,
        auth_credential: &[u8],
        response_bytes: &[u8],
    ) -> Result<Vec<u8>, OpaqueError> {
        let resp = RegistrationResponse::<Suite>::deserialize(response_bytes)
            .map_err(|_| OpaqueError::Deserialization)?;
        let res = self
            .state
            .finish(
                rng,
                auth_credential,
                resp,
                ClientRegistrationFinishParameters::default(),
            )
            .map_err(|_| OpaqueError::RegistrationFailed)?;
        Ok(res.message.serialize().to_vec())
    }
}

/// Client-side OPAQUE login state.
pub struct OpaqueClientLogin {
    state: ClientLogin<Suite>,
}

impl fmt::Debug for OpaqueClientLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueClientLogin(<redacted>)")
    }
}

impl OpaqueClientLogin {
    /// Starts OPAQUE login with `auth_credential`, returning `(state, request_bytes)`.
    pub fn start(
        rng: &mut impl CryptoRng,
        auth_credential: &[u8],
    ) -> Result<(Self, Vec<u8>), OpaqueError> {
        let res = ClientLogin::<Suite>::start(rng, auth_credential)
            .map_err(|_| OpaqueError::LoginStartFailed)?;
        Ok((Self { state: res.state }, res.message.serialize().to_vec()))
    }

    /// Finishes OPAQUE login from the server's `response_bytes`, returning `(finalization_bytes, session_key)`.
    pub fn finish(
        self,
        rng: &mut impl CryptoRng,
        auth_credential: &[u8],
        response_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), OpaqueError> {
        let resp = opaque_ke::CredentialResponse::<Suite>::deserialize(response_bytes)
            .map_err(|_| OpaqueError::Deserialization)?;
        let res = self
            .state
            .finish(
                rng,
                auth_credential,
                resp,
                ClientLoginFinishParameters::default(),
            )
            .map_err(|_| OpaqueError::LoginFailed)?;
        Ok((res.message.serialize().to_vec(), res.session_key.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;

    use opaque_ke::keypair::{KeyPair, PrivateKey};
    use opaque_ke::rand::{TryCryptoRng, TryRng};
    use opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters,
    };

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

    fn hex(input: &str) -> Vec<u8> {
        let digits: Vec<u8> = input.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// Supplies a fixed prefix (the OPRF seed), then deterministic bytes for
    /// key generation.
    struct SequenceRng {
        prefix: Vec<u8>,
        pos: usize,
        counter: u64,
    }

    impl SequenceRng {
        fn new(prefix: Vec<u8>) -> Self {
            Self {
                prefix,
                pos: 0,
                counter: 0,
            }
        }
    }

    impl TryRng for SequenceRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.counter = self.counter.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.counter;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            Ok(z ^ (z >> 31))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let mut written = 0;
            while written < dst.len() && self.pos < self.prefix.len() {
                dst[written] = self.prefix[self.pos];
                written += 1;
                self.pos += 1;
            }
            for chunk in dst[written..].chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for SequenceRng {}

    #[test]
    fn matches_rfc9807_c11_registration_response() {
        // RFC 9807 §C.1.1: ristretto255-SHA512, SHA-512, identity KSF.
        let oprf_seed = hex(
            "f433d0227b0b9dd54f7c4422b600e764e47fb503f1f9a0f0a47c6606b054a7f\
             dc65347f1a08f277e22358bbabe26f823fca82c7848e9a75661f4ec5d5c1989ef",
        );
        let server_private_key =
            hex("47451a85372f8b3537e249d7b54188091fb18edde78094b43e2ba42b5eb89f0d");
        let request = hex("5059ff249eb1551b7ce4991f3336205bde44a105a032e747d21bf382e75f7a71");
        let expected = hex(
            "7408a268083e03abc7097fc05b587834539065e86fb0c7b6342fcf5e01e5b019\
             b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78",
        );

        let mut rng = SequenceRng::new(oprf_seed);
        let secret =
            PrivateKey::<opaque_ke::Ristretto255>::deserialize(&server_private_key).unwrap();
        let keypair = KeyPair::new(secret.clone(), secret.public_key());
        let setup = ServerSetup::<Suite>::new_with_key_pair(&mut rng, keypair);

        let request = RegistrationRequest::<Suite>::deserialize(&request).unwrap();
        let result = ServerRegistration::<Suite>::start(&setup, request, &hex("31323334")).unwrap();
        assert_eq!(result.message.serialize().to_vec(), expected);
    }

    const ID: &[u8] = b"account-identifier";

    #[test]
    fn registration_and_login_round_trip() {
        let mut rng = TestRng(0x1234);
        let server = OpaqueServer::generate(&mut rng);

        let client_start = ClientRegistration::<Suite>::start(&mut rng, b"password").unwrap();
        let start = server
            .registration_start(ID, &client_start.message.serialize())
            .unwrap();
        let client_finish = client_start
            .state
            .finish(
                &mut rng,
                b"password",
                opaque_ke::RegistrationResponse::<Suite>::deserialize(&start.response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();
        let password_file =
            OpaqueServer::registration_finish(&client_finish.message.serialize()).unwrap();

        let client_login = ClientLogin::<Suite>::start(&mut rng, b"password").unwrap();
        let login = server
            .login_start(
                &mut rng,
                ID,
                Some(&password_file),
                &client_login.message.serialize(),
            )
            .unwrap();
        let client_final = client_login
            .state
            .finish(
                &mut rng,
                b"password",
                opaque_ke::CredentialResponse::<Suite>::deserialize(&login.response).unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .unwrap();
        let server_key =
            OpaqueServer::login_finish(&login.state, &client_final.message.serialize()).unwrap();
        assert_eq!(server_key, client_final.session_key.to_vec());
    }

    #[test]
    fn wrong_password_cannot_finish_login() {
        let mut rng = TestRng(0x1234);
        let server = OpaqueServer::generate(&mut rng);
        let client_start = ClientRegistration::<Suite>::start(&mut rng, b"password").unwrap();
        let start = server
            .registration_start(ID, &client_start.message.serialize())
            .unwrap();
        let client_finish = client_start
            .state
            .finish(
                &mut rng,
                b"password",
                opaque_ke::RegistrationResponse::<Suite>::deserialize(&start.response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();
        let password_file =
            OpaqueServer::registration_finish(&client_finish.message.serialize()).unwrap();

        let client_login = ClientLogin::<Suite>::start(&mut rng, b"wrong").unwrap();
        let login = server
            .login_start(
                &mut rng,
                ID,
                Some(&password_file),
                &client_login.message.serialize(),
            )
            .unwrap();
        assert!(
            client_login
                .state
                .finish(
                    &mut rng,
                    b"wrong",
                    opaque_ke::CredentialResponse::<Suite>::deserialize(&login.response).unwrap(),
                    ClientLoginFinishParameters::default(),
                )
                .is_err()
        );
    }

    #[test]
    fn replayed_finalization_is_rejected() {
        let mut rng = TestRng(0x55);
        let server = OpaqueServer::generate(&mut rng);
        let client_start = ClientRegistration::<Suite>::start(&mut rng, b"password").unwrap();
        let start = server
            .registration_start(ID, &client_start.message.serialize())
            .unwrap();
        let client_finish = client_start
            .state
            .finish(
                &mut rng,
                b"password",
                opaque_ke::RegistrationResponse::<Suite>::deserialize(&start.response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();
        let password_file =
            OpaqueServer::registration_finish(&client_finish.message.serialize()).unwrap();

        let client_login = ClientLogin::<Suite>::start(&mut rng, b"password").unwrap();
        let login = server
            .login_start(
                &mut rng,
                ID,
                Some(&password_file),
                &client_login.message.serialize(),
            )
            .unwrap();
        let finalization = client_login
            .state
            .finish(
                &mut rng,
                b"password",
                opaque_ke::CredentialResponse::<Suite>::deserialize(&login.response).unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .unwrap();
        let finalization_bytes = finalization.message.serialize();
        assert!(OpaqueServer::login_finish(&login.state, &finalization_bytes).is_ok());

        // Captured finalization against a fresh transcript must fail.
        let fresh = ClientLogin::<Suite>::start(&mut rng, b"password").unwrap();
        let fresh_login = server
            .login_start(
                &mut rng,
                ID,
                Some(&password_file),
                &fresh.message.serialize(),
            )
            .unwrap();
        assert_eq!(
            OpaqueServer::login_finish(&fresh_login.state, &finalization_bytes),
            Err(OpaqueError::LoginFailed)
        );
    }

    #[test]
    fn setup_and_state_serialization_round_trip() {
        let mut rng = TestRng(0x1234);
        let server = OpaqueServer::generate(&mut rng);
        let bytes = server.serialize();
        let restored = OpaqueServer::deserialize(&bytes).unwrap();
        assert_eq!(restored.serialize(), bytes);
        assert!(OpaqueServer::deserialize(&bytes[..bytes.len() - 1]).is_err());

        let client_start = ClientRegistration::<Suite>::start(&mut rng, b"password").unwrap();
        let start = restored
            .registration_start(ID, &client_start.message.serialize())
            .unwrap();
        assert!(!start.response.is_empty());
    }
}
