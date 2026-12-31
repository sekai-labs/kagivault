//! User registration, OPAQUE login, and CLI invocation helpers for E2E tests.

use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_client::{KdfInput, PendingLogin, PendingRegistration};
use kagivault_crypto::AgreementKeyPair;
use kagivault_crypto::asymmetric::signing_public_key;
use serde_json::Value;

use crate::http::{Http, Result};

pub(crate) struct UserKeys {
    pub(crate) agreement_public: [u8; 32],
    pub(crate) signing_seed: [u8; 32],
    pub(crate) signing_public: [u8; 32],
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn register(
    http: &Http,
    email: &str,
    password: &[u8],
) -> Result<(uuid::Uuid, [u8; 16], [u8; 32], UserKeys)> {
    let salt = [0x41u8; 16];
    let secret_key = [0x42u8; 32];
    let agreement_secret = [0x43u8; 32];
    let agreement_public = AgreementKeyPair::from_secret(agreement_secret).public_key();
    let signing_seed = [0x44u8; 32];
    let signing_public = signing_public_key(&signing_seed);
    let input = KdfInput::new(password.to_vec(), salt, secret_key);
    let mut rng = rand::rng();
    let (pending, start_req) =
        PendingRegistration::start(&mut rng, &input, String::new()).map_err(|e| e.to_string())?;
    let body = serde_json::to_value(&start_req).map_err(|e| e.to_string())?;
    let (status, resp) = http.post(
        "/api/v1/auth/register/start",
        None,
        &[
            ("X-Kagivault-Email", email),
            ("X-Kagivault-Display-Name", "E2E User"),
        ],
        &body,
    )?;
    if status != 200 {
        return Err(format!("register/start {email} status {status}"));
    }
    let resp_msg = resp
        .get("credentialResponse")
        .and_then(Value::as_str)
        .ok_or("missing credentialResponse")?;
    let server_response = STANDARD.decode(resp_msg).map_err(|e| e.to_string())?;
    let (_creds, finish_req) = pending
        .finish(&mut rng, &server_response, agreement_public, &signing_seed)
        .map_err(|e| e.to_string())?;
    let body = serde_json::to_value(&finish_req).map_err(|e| e.to_string())?;
    let (status, resp) = http.post(
        "/api/v1/auth/register/finish",
        None,
        &[
            ("X-Kagivault-Email", email),
            ("X-Kagivault-Display-Name", "E2E User"),
        ],
        &body,
    )?;
    if status != 200 {
        return Err(format!("register/finish {email} status {status}"));
    }
    let account_id = uuid::Uuid::parse_str(
        resp.get("accountId")
            .and_then(Value::as_str)
            .ok_or("missing accountId")?,
    )
    .map_err(|e| e.to_string())?;
    Ok((
        account_id,
        salt,
        secret_key,
        UserKeys {
            agreement_public,
            signing_seed,
            signing_public,
        },
    ))
}

pub(crate) fn login(
    http: &Http,
    email: &str,
    password: &[u8],
    salt: [u8; 16],
    secret_key: [u8; 32],
) -> Result<(String, uuid::Uuid)> {
    let input = KdfInput::new(password.to_vec(), salt, secret_key);
    let mut rng = rand::rng();
    let (pending, start_req) =
        PendingLogin::start(&mut rng, email.to_owned(), &input).map_err(|e| e.to_string())?;
    let body = serde_json::to_value(&start_req).map_err(|e| e.to_string())?;
    let (status, resp) = http.post("/api/v1/auth/opaque/start", None, &[], &body)?;
    if status != 200 {
        return Err(format!("login/start {email} status {status}"));
    }
    let resp_msg = resp
        .get("credentialResponse")
        .and_then(Value::as_str)
        .ok_or("missing credentialResponse")?;
    let server_response = STANDARD.decode(resp_msg).map_err(|e| e.to_string())?;
    let device = kagivault_protocol::auth::DeviceDescriptor {
        name: "e2e".to_owned(),
        kind: kagivault_protocol::auth::DeviceKind::Cli,
    };
    let (_creds, finish_req) = pending
        .finish(&mut rng, &server_response, device)
        .map_err(|e| e.to_string())?;
    let body = serde_json::to_value(&finish_req).map_err(|e| e.to_string())?;
    let (status, resp) = http.post(
        "/api/v1/auth/opaque/finish",
        None,
        &[
            ("X-Kagivault-Email", email),
            ("X-Kagivault-Client", "native"),
        ],
        &body,
    )?;
    if status != 200 {
        return Err(format!("login/finish {email} status {status}"));
    }
    let token = resp
        .get("bearerToken")
        .and_then(Value::as_str)
        .ok_or("missing bearerToken")?
        .to_owned();
    let session_id = uuid::Uuid::parse_str(
        resp.get("sessionId")
            .and_then(Value::as_str)
            .ok_or("missing sessionId")?,
    )
    .map_err(|e| e.to_string())?;
    Ok((token, session_id))
}

pub(crate) fn run_cli(
    cli_bin: &Path,
    base: &str,
    env_id: &str,
    signer_hex: &str,
    token: &str,
    key_hex: &str,
) -> Result<(i32, String)> {
    let dir = std::env::temp_dir();
    let token_path = dir.join(format!(
        "kgv-token-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let key_path = dir.join(format!(
        "kgv-key-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::write(&token_path, token).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, key_hex).map_err(|e| e.to_string())?;
    let output = Command::new(cli_bin)
        .args([
            "run",
            "--server",
            base,
            "--environment",
            env_id,
            "--signer-key",
            signer_hex,
            "--token-file",
            token_path.to_str().ok_or("path")?,
            "--key-file",
            key_path.to_str().ok_or("path")?,
            "--",
            "sh",
            "-c",
            "printf %s \"$DB_PASS\"",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&token_path);
    let _ = std::fs::remove_file(&key_path);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    Ok((output.status.code().unwrap_or(1), stdout))
}
