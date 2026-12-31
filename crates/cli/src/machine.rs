//! Machine-identity secret retrieval, local decryption, and environment injection.

use core::fmt;
use std::io::Read as _;

use kagivault_client::{ClientVaultError, decrypt_item, open_signed_grant, unwrap_key};
use kagivault_crypto::Purpose;
use kagivault_crypto::labels::{GRANT_FORMAT_VERSION, RECIPIENT_KEY_LEN};
use kagivault_crypto::{AgreementKeyPair, GrantBinding, KeyId, ObjectId, ScopeId};
use kagivault_protocol::secrets::MachineEnvironmentResponse;
use zeroize::Zeroize;

/// CLI failure. Messages never include tokens, private keys, or secret values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    Usage,
    Config,
    Network,
    Http(u16),
    Protocol,
    Unauthorized,
    Grant,
    Crypto,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => f.write_str("invalid CLI usage"),
            Self::Config => f.write_str("missing or invalid configuration"),
            Self::Network => f.write_str("server request failed"),
            Self::Http(status) => write!(f, "server returned HTTP {status}"),
            Self::Protocol => f.write_str("invalid server response"),
            Self::Unauthorized => f.write_str("machine token was rejected"),
            Self::Grant => f.write_str("machine grant verification failed"),
            Self::Crypto => f.write_str("local decryption failed"),
        }
    }
}

impl core::error::Error for CliError {}

/// Fetches and reads the raw JSON response, preserving one body read.
pub fn fetch_environment_bytes(
    server: &str,
    environment_id: &str,
    token: &str,
) -> Result<Vec<u8>, CliError> {
    let base = server.trim_end_matches('/');
    let url = format!("{base}/api/v1/secrets/environments/{environment_id}/machine-read");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(core::time::Duration::from_secs(15)))
        .build()
        .into();
    let mut response = match agent
        .get(&url)
        .header("Authorization", format!("Bearer {token}"))
        .header("Accept", "application/json")
        .call()
    {
        Ok(resp) => resp,
        Err(ureq::Error::StatusCode(code)) => {
            return Err(if code == 401 || code == 403 {
                CliError::Unauthorized
            } else {
                CliError::Http(code)
            });
        }
        Err(_) => return Err(CliError::Network),
    };
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .read_to_end(&mut bytes)
        .map_err(|_| CliError::Network)?;
    Ok(bytes)
}

/// Fetches and parses the machine environment response.
pub fn fetch_environment_response(
    server: &str,
    environment_id: &str,
    token: &str,
) -> Result<MachineEnvironmentResponse, CliError> {
    let bytes = fetch_environment_bytes(server, environment_id, token)?;
    serde_json::from_slice(&bytes).map_err(|_| CliError::Protocol)
}

fn array16(bytes: &[u8], start: usize) -> Result<[u8; 16], CliError> {
    bytes
        .get(start..start + 16)
        .and_then(|s| s.try_into().ok())
        .ok_or(CliError::Grant)
}

fn array32(bytes: &[u8], start: usize) -> Result<[u8; 32], CliError> {
    bytes
        .get(start..start + 32)
        .and_then(|s| s.try_into().ok())
        .ok_or(CliError::Grant)
}

/// Parses a grant payload header and opens the HPKE-sealed environment key.
///
/// Verifies the grant signature, recipient binding, purpose, format, and that
/// the grant targets `expected_environment`.
pub fn open_machine_grant(
    payload: &[u8],
    signature: &[u8; 64],
    signer_id: &[u8; 16],
    signer_public_key: &[u8; 32],
    agreement_secret: &[u8; 32],
    expected_environment: &[u8; 16],
) -> Result<([u8; 32], GrantBinding), CliError> {
    if payload.len() < 88 || payload[0] != GRANT_FORMAT_VERSION {
        return Err(CliError::Grant);
    }
    let purpose = Purpose::from_u8(payload[1]).map_err(|_| CliError::Grant)?;
    if purpose != Purpose::KeyGrant {
        return Err(CliError::Grant);
    }
    let scope = array16(payload, 2)?;
    let object = array16(payload, 18)?;
    let key_id = array16(payload, 34)?;
    let recipient = array32(payload, 50)?;
    let key_version = u32::from_be_bytes(payload[82..86].try_into().map_err(|_| CliError::Grant)?);
    let wrapped_len =
        u16::from_be_bytes(payload[86..88].try_into().map_err(|_| CliError::Grant)?) as usize;
    if payload.len() != 88 + wrapped_len || recipient.len() != RECIPIENT_KEY_LEN {
        return Err(CliError::Grant);
    }
    if object != *expected_environment {
        return Err(CliError::Grant);
    }
    let derived_public = AgreementKeyPair::from_secret(*agreement_secret).public_key();
    if derived_public != recipient {
        return Err(CliError::Grant);
    }
    let binding = GrantBinding {
        purpose,
        scope_id: ScopeId::from_bytes(scope),
        object_id: ObjectId::from_bytes(object),
        key_id: KeyId::from_bytes(key_id),
        recipient_public_key: recipient,
        key_version,
    };
    let key = open_signed_grant(
        &binding,
        signer_public_key,
        signer_id,
        payload,
        signature,
        agreement_secret,
    )
    .map_err(|_| CliError::Grant)?;
    Ok((key, binding))
}

/// Decrypts all secrets in a machine response locally.
///
/// `signer_pin` pins the grant signer's Ed25519 public key out of band. When
/// absent, the key supplied by the server response is still verified against
/// the signed payload, but not pinned.
pub fn decrypt_machine_response(
    response: &MachineEnvironmentResponse,
    agreement_secret: &[u8; 32],
    expected_environment: &[u8; 16],
    signer_pin: Option<&[u8; 32]>,
) -> Result<Vec<(String, String)>, CliError> {
    let signer_key = signer_pin
        .copied()
        .or_else(|| {
            response
                .signer_signing_public_key
                .as_ref()
                .map(|k| *k.as_bytes())
        })
        .ok_or(CliError::Grant)?;
    let (env_key, _binding) = open_machine_grant(
        response.payload.as_bytes(),
        response.signature.as_bytes(),
        response.signer_account_id.as_bytes(),
        &signer_key,
        agreement_secret,
        expected_environment,
    )?;
    let mut env_key = env_key;
    let mut out = Vec::with_capacity(response.secrets.len());
    for secret in &response.secrets {
        let mut version_key = unwrap_key(&env_key, secret.wrapped_version_key.as_bytes())
            .map_err(|_| CliError::Crypto)?;
        let plaintext =
            decrypt_item(&version_key, secret.envelope.as_bytes()).map_err(|_| CliError::Crypto)?;
        version_key.zeroize();
        let value = String::from_utf8(plaintext).map_err(|_| CliError::Crypto)?;
        if secret.name.is_empty() || secret.name.contains('\0') || secret.name.contains('=') {
            return Err(CliError::Crypto);
        }
        out.push((secret.name.clone(), value));
    }
    env_key.zeroize();
    Ok(out)
}

#[allow(dead_code)]
fn _keep_client_error(_: ClientVaultError) {}

#[cfg(test)]
mod tests {
    use super::*;
    use kagivault_client::{create_signed_grant, encrypt_item, wrap_key};
    use kagivault_crypto::asymmetric::signing_public_key;
    use kagivault_protocol::secrets::EncryptedSecretDto;
    use kagivault_protocol::{Envelope, GrantPayload, PublicKey, Signature};
    use uuid::Uuid;

    #[test]
    fn decrypts_machine_response_and_rejects_wrong_environment_or_pin() {
        let mut rng = rand::rng();
        let agreement_secret = [0x33u8; 32];
        let recipient = AgreementKeyPair::from_secret(agreement_secret).public_key();
        let signer_seed = [0x44u8; 32];
        let signer_id = [0x55u8; 16];
        let env_id = *Uuid::from_u128(0x999).as_bytes();
        let binding = GrantBinding {
            purpose: Purpose::KeyGrant,
            scope_id: ScopeId::from_bytes([0x11; 16]),
            object_id: ObjectId::from_bytes(env_id),
            key_id: KeyId::from_bytes([0x22; 16]),
            recipient_public_key: recipient,
            key_version: 1,
        };
        let env_key = [0x66u8; 32];
        let (payload, signature) =
            create_signed_grant(&mut rng, &binding, &env_key, &signer_id, &signer_seed).unwrap();

        let version_key = [0x77u8; 32];
        let envelope = encrypt_item(
            &mut rng,
            &version_key,
            KeyId::from_bytes([1; 16]),
            ScopeId::from_bytes([2; 16]),
            ObjectId::from_bytes([3; 16]),
            1,
            b"super-secret-value",
        )
        .unwrap();
        let wrapped_version_key = wrap_key(
            &mut rng,
            &env_key,
            Purpose::KeyWrap,
            KeyId::from_bytes([1; 16]),
            ScopeId::from_bytes([2; 16]),
            ObjectId::from_bytes([3; 16]),
            1,
            &version_key,
        )
        .unwrap();
        let response = MachineEnvironmentResponse {
            grant_id: Uuid::nil(),
            signer_account_id: Uuid::from_bytes(signer_id),
            signer_signing_public_key: Some(PublicKey::new(signing_public_key(&signer_seed))),
            payload: GrantPayload::new(payload),
            signature: Signature::new(signature),
            secrets: vec![EncryptedSecretDto {
                secret_id: Uuid::nil(),
                name: "DB_PASS".to_owned(),
                version: 1,
                envelope: Envelope::new(envelope),
                wrapped_version_key: Envelope::new(wrapped_version_key),
            }],
        };

        let values = decrypt_machine_response(&response, &agreement_secret, &env_id, None).unwrap();
        assert_eq!(
            values,
            vec![("DB_PASS".to_owned(), "super-secret-value".to_owned())]
        );

        let wrong_env = [0u8; 16];
        assert_eq!(
            decrypt_machine_response(&response, &agreement_secret, &wrong_env, None),
            Err(CliError::Grant)
        );
        let wrong_pin = [0x99u8; 32];
        assert_eq!(
            decrypt_machine_response(&response, &agreement_secret, &env_id, Some(&wrong_pin)),
            Err(CliError::Grant)
        );
    }
}
