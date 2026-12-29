//! `wasm-bindgen` browser exports keeping credentials and vault keys inside WASM memory.

use std::convert::Infallible;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_client::{
    KdfInput, PendingLogin, PendingRegistration, decrypt_item, encrypt_item, generate_password,
    unwrap_key, wrap_key,
};
use kagivault_crypto::asymmetric::AgreementKeyPair;
use kagivault_crypto::{KeyId, ObjectId, Purpose, ScopeId};
use kagivault_protocol::auth::{DeviceDescriptor, DeviceKind};
use rand::TryRng;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// `CryptoRng` backed by `getrandom` (`wasm_js` in browser, OS CSPRNG natively).
struct BrowserRng;

impl TryRng for BrowserRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dest).expect("CSPRNG failure");
        Ok(())
    }
}

impl rand::rand_core::TryCryptoRng for BrowserRng {}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultItemPayload {
    title: String,
    username: String,
    password: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    totp: String,
    #[serde(default)]
    notes: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedItemOutput {
    envelope_b64: String,
    wrapped_item_key_b64: String,
}

/// Stateful browser WASM controller holding in-flight OPAQUE handshakes and
/// unlocked client keys strictly inside WASM linear memory.
#[wasm_bindgen]
pub struct WasmClient {
    pending_reg: Option<PendingRegistration>,
    pending_login: Option<PendingLogin>,
    account_kek: Option<[u8; 32]>,
    vault_key: Option<[u8; 32]>,
}

impl core::fmt::Debug for WasmClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WasmClient")
            .field("unlocked", &self.account_kek.is_some())
            .field("vault_key_loaded", &self.vault_key.is_some())
            .finish()
    }
}

impl Default for WasmClient {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl WasmClient {
    /// Creates a new browser WASM client instance.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending_reg: None,
            pending_login: None,
            account_kek: None,
            vault_key: None,
        }
    }

    /// Generates a fresh 32-byte Secret Key as a 64-character hex string.
    pub fn generate_secret_key() -> Result<String, JsValue> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(hex_encode(&key))
    }

    /// Generates a fresh 16-byte Argon2id salt as a 32-character hex string.
    pub fn generate_salt() -> Result<String, JsValue> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(hex_encode(&salt))
    }

    /// Starts OPAQUE registration and returns serialized `RegistrationStartRequest` JSON.
    pub fn start_registration(
        &mut self,
        password: &str,
        salt_hex: &str,
        secret_key_hex: &str,
        invitation_token: &str,
    ) -> Result<String, JsValue> {
        let salt: [u8; 16] = hex_decode_exact(salt_hex)?;
        let secret_key: [u8; 32] = hex_decode_exact(secret_key_hex)?;
        let input = KdfInput::new(password.as_bytes().to_vec(), salt, secret_key);
        let mut rng = BrowserRng;
        let (pending, req) =
            PendingRegistration::start(&mut rng, &input, invitation_token.to_owned())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.pending_reg = Some(pending);
        serde_json::to_string(&req).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Completes OPAQUE registration and returns serialized `RegistrationFinishRequest` JSON.
    pub fn finish_registration(&mut self, server_response_b64: &str) -> Result<String, JsValue> {
        let pending = self
            .pending_reg
            .take()
            .ok_or_else(|| JsValue::from_str("no pending registration"))?;
        let resp = STANDARD
            .decode(server_response_b64)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mut agreement_seed = [0u8; 32];
        let mut signing_seed = [0u8; 32];
        getrandom::fill(&mut agreement_seed).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut signing_seed).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let agreement_pub = AgreementKeyPair::from_secret(agreement_seed).public_key();
        let mut rng = BrowserRng;
        let (creds, req) = pending
            .finish(&mut rng, &resp, agreement_pub, &signing_seed)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.account_kek = Some(*creds.account_kek());
        serde_json::to_string(&req).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Starts OPAQUE login and returns serialized `LoginStartRequest` JSON.
    pub fn start_login(
        &mut self,
        email: &str,
        password: &str,
        salt_hex: &str,
        secret_key_hex: &str,
    ) -> Result<String, JsValue> {
        let salt: [u8; 16] = hex_decode_exact(salt_hex)?;
        let secret_key: [u8; 32] = hex_decode_exact(secret_key_hex)?;
        let input = KdfInput::new(password.as_bytes().to_vec(), salt, secret_key);
        let mut rng = BrowserRng;
        let (pending, req) = PendingLogin::start(&mut rng, email.to_owned(), &input)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.pending_login = Some(pending);
        serde_json::to_string(&req).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Completes OPAQUE login and returns serialized `LoginFinishRequest` JSON.
    pub fn finish_login(
        &mut self,
        server_response_b64: &str,
        device_name: &str,
    ) -> Result<String, JsValue> {
        let pending = self
            .pending_login
            .take()
            .ok_or_else(|| JsValue::from_str("no pending login"))?;
        let resp = STANDARD
            .decode(server_response_b64)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mut rng = BrowserRng;
        let (creds, req) = pending
            .finish(
                &mut rng,
                &resp,
                DeviceDescriptor {
                    name: device_name.to_owned(),
                    kind: DeviceKind::Web,
                },
            )
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.account_kek = Some(*creds.account_kek());
        serde_json::to_string(&req).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Re-derives and loads `account_kek` locally from the master password,
    /// account salt, and Secret Key without re-authenticating over the network.
    /// Used to unlock an existing browser session after a page reload.
    pub fn unlock_account(
        &mut self,
        password: &str,
        salt_hex: &str,
        secret_key_hex: &str,
    ) -> Result<(), JsValue> {
        let salt: [u8; 16] = hex_decode_exact(salt_hex)?;
        let secret_key: [u8; 32] = hex_decode_exact(secret_key_hex)?;
        let input = KdfInput::new(password.as_bytes().to_vec(), salt, secret_key);
        let creds = input
            .derive()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.account_kek = Some(*creds.account_kek());
        Ok(())
    }

    /// Returns whether the client currently holds an unlocked `account_kek` in WASM memory.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.account_kek.is_some()
    }

    /// Clears all in-memory keys on lock or sign-out.
    pub fn lock(&mut self) {
        self.pending_reg = None;
        self.pending_login = None;
        self.account_kek = None;
        self.vault_key = None;
    }

    /// Generates a new random personal vault key wrapped under `account_kek` (base64)
    /// and keeps the unwrapped vault key in WASM memory for item operations.
    pub fn create_wrapped_vault_key(&mut self) -> Result<String, JsValue> {
        let kek = self
            .account_kek
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let mut vault_key = [0u8; 32];
        let mut key_id = [0u8; 16];
        let mut scope_id = [0u8; 16];
        let mut object_id = [0u8; 16];
        getrandom::fill(&mut vault_key).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut key_id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut scope_id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut object_id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mut rng = BrowserRng;
        let wrapped = wrap_key(
            &mut rng,
            &kek,
            Purpose::KeyWrap,
            KeyId::from_bytes(key_id),
            ScopeId::from_bytes(scope_id),
            ObjectId::from_bytes(object_id),
            1,
            &vault_key,
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.vault_key = Some(vault_key);
        Ok(STANDARD.encode(wrapped))
    }

    /// Unwraps a vault key with `account_kek` and keeps it in WASM memory for
    /// item encryption and decryption.
    pub fn set_vault_key_from_wrapped(
        &mut self,
        wrapped_vault_key_b64: &str,
    ) -> Result<(), JsValue> {
        let kek = self
            .account_kek
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let wrapped = STANDARD
            .decode(wrapped_vault_key_b64)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let vault_key =
            unwrap_key(&kek, &wrapped).map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.vault_key = Some(vault_key);
        Ok(())
    }

    /// Encrypts a vault item under a fresh item key wrapped under `vault_key`.
    pub fn encrypt_vault_item(
        &self,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        totp: &str,
        notes: &str,
    ) -> Result<String, JsValue> {
        let vault_key = self
            .vault_key
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let mut item_key = [0u8; 32];
        let mut key_id = [0u8; 16];
        let mut scope_id = [0u8; 16];
        let mut object_id = [0u8; 16];
        getrandom::fill(&mut item_key).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut key_id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut scope_id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        getrandom::fill(&mut object_id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let payload = VaultItemPayload {
            title: title.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            url: url.to_owned(),
            totp: totp.to_owned(),
            notes: notes.to_owned(),
        };
        let plaintext =
            serde_json::to_vec(&payload).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mut rng = BrowserRng;
        let envelope = encrypt_item(
            &mut rng,
            &item_key,
            KeyId::from_bytes(key_id),
            ScopeId::from_bytes(scope_id),
            ObjectId::from_bytes(object_id),
            1,
            &plaintext,
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let wrapped_key = wrap_key(
            &mut rng,
            &vault_key,
            Purpose::KeyWrap,
            KeyId::from_bytes(key_id),
            ScopeId::from_bytes(scope_id),
            ObjectId::from_bytes(object_id),
            1,
            &item_key,
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let out = EncryptedItemOutput {
            envelope_b64: STANDARD.encode(envelope),
            wrapped_item_key_b64: STANDARD.encode(wrapped_key),
        };
        serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Decrypts a vault item envelope using the wrapped item key and `vault_key`.
    pub fn decrypt_vault_item(
        &self,
        envelope_b64: &str,
        wrapped_item_key_b64: &str,
    ) -> Result<String, JsValue> {
        let vault_key = self
            .vault_key
            .ok_or_else(|| JsValue::from_str("vault is locked"))?;
        let wrapped = STANDARD
            .decode(wrapped_item_key_b64)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let item_key =
            unwrap_key(&vault_key, &wrapped).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let envelope = STANDARD
            .decode(envelope_b64)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let plaintext =
            decrypt_item(&item_key, &envelope).map_err(|e| JsValue::from_str(&e.to_string()))?;
        String::from_utf8(plaintext).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Generates a random password inside WASM.
    pub fn generate_password(&self, len: usize, symbols: bool) -> String {
        let mut rng = BrowserRng;
        generate_password(&mut rng, len, symbols)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_exact<const N: usize>(hex: &str) -> Result<[u8; N], JsValue> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return Err(JsValue::from_str("invalid hex length"));
    }
    let mut out = [0u8; N];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let s = core::str::from_utf8(chunk).map_err(|_| JsValue::from_str("invalid utf8"))?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| JsValue::from_str("invalid hex"))?;
    }
    Ok(out)
}
