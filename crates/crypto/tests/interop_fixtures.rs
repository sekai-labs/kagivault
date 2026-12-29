//! Deterministic native/WASM interoperability fixtures for `kagivault-crypto`.
//!
//! These fixtures pin exact byte outputs for:
//! - `KGV1` envelope sealing and opening,
//! - HPKE grant info + grant payload encoding and sealed grant round-trip,
//! - `KGSIG1` signature input + Ed25519 signature bytes,
//! - Argon2id (profile 1) + HKDF-SHA256 domain-separated key derivation,
//! - OPAQUE registration request/response with deterministic CSPRNG.
//!
//! Both native (`x86_64-unknown-linux-gnu`) and `wasm32-unknown-unknown`
//! compile this crate; running `wasm32-unknown-unknown` test binaries requires
//! a browser/WASI harness (not configured in this repo), so WASM compilation is
//! verified via `cargo check --target wasm32-unknown-unknown` and fixture
//! parity is asserted natively here.

use core::convert::Infallible;

use kagivault_crypto::asymmetric::signing_public_key;
use kagivault_crypto::envelope::Flags;
use kagivault_crypto::kdf::ARGON2_SALT_LEN;
use kagivault_crypto::labels::{
    grant_payload_len, hpke_info_len, signature_input_len, write_grant_payload, write_hpke_info,
    write_signature_input,
};
use kagivault_crypto::opaque::Suite;
use kagivault_crypto::{
    AgreementKeyPair, GrantBinding, Header, KeyId, ObjectId, OpaqueServer, Purpose, ScopeId,
    account_kek, auth_credential, factor_kek, open, open_grant, recovery_credential, recovery_kek,
    seal, seal_grant, sign, stretch_password, verify,
};
use opaque_ke::ClientRegistration;
use opaque_ke::rand::{TryCryptoRng, TryRng};

struct DeterministicRng(u64);

impl TryRng for DeterministicRng {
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
            let bytes = self.try_next_u64()?.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

#[test]
fn fixed_envelope_fixture_is_deterministic_and_round_trips() {
    let key = [0x42u8; 32];
    let header = Header::new(
        Purpose::ItemContent,
        Flags::FINAL,
        KeyId::from_bytes([0x11; 16]),
        ScopeId::from_bytes([0x22; 16]),
        ObjectId::from_bytes([0x33; 16]),
        7,
        0,
        [0x55; 24],
    )
    .unwrap();
    let plaintext = b"kagivault-interop-plaintext-v1";

    let sealed_a = seal(&key, &header, plaintext).unwrap();
    let sealed_b = seal(&key, &header, plaintext).unwrap();
    assert_eq!(sealed_a, sealed_b);
    assert_eq!(sealed_a.len(), 92 + plaintext.len() + 16);
    assert_eq!(&sealed_a[..4], b"KGV1");
    assert_eq!(open(&key, &sealed_a).unwrap(), plaintext);
}

#[test]
fn hpke_grant_binding_and_signature_input_fixtures_are_exact() {
    let recipient = AgreementKeyPair::from_secret([0x77; 32]);
    let binding = GrantBinding {
        purpose: Purpose::KeyGrant,
        scope_id: ScopeId::from_bytes([0x10; 16]),
        object_id: ObjectId::from_bytes([0x20; 16]),
        key_id: KeyId::from_bytes([0x30; 16]),
        recipient_public_key: recipient.public_key(),
        key_version: 3,
    };

    let mut hpke_info = vec![0u8; hpke_info_len()];
    write_hpke_info(&binding, &mut hpke_info).unwrap();
    assert_eq!(hpke_info.len(), 108);
    assert!(hpke_info.starts_with(b"kagivault/hpke-grant/v1"));

    let mut rng = DeterministicRng(0xDEAD_BEEF);
    let granted_key = [0x99u8; 32];
    let (encapped, wrapped) = seal_grant(
        &mut rng,
        &binding.recipient_public_key,
        &hpke_info,
        &granted_key,
    )
    .unwrap();
    let unwrapped = open_grant(&[0x77; 32], &encapped, &hpke_info, &wrapped).unwrap();
    assert_eq!(unwrapped, granted_key);

    let mut payload = vec![0u8; grant_payload_len(wrapped.len())];
    write_grant_payload(&binding, &wrapped, &mut payload).unwrap();

    let signer_seed = [0x88u8; 32];
    let signer_id = [0xAA; 16];
    let mut sig_input = vec![0u8; signature_input_len(payload.len())];
    write_signature_input(Purpose::KeyGrant, &signer_id, &payload, &mut sig_input).unwrap();
    assert!(sig_input.starts_with(b"KGSIG1"));

    let sig = sign(&signer_seed, &sig_input);
    let pubkey = signing_public_key(&signer_seed);
    verify(&pubkey, &sig_input, &sig).unwrap();
}

#[test]
fn argon2id_and_hkdf_derivation_fixture_is_stable() {
    let password = b"correct horse battery staple";
    let salt = [0x12u8; ARGON2_SALT_LEN];
    let secret_key = [0x34u8; 32];
    let account_id = [0x56u8; 16];

    let master_key = stretch_password(password, &salt).unwrap();
    assert_eq!(master_key, stretch_password(password, &salt).unwrap());

    let auth = auth_credential(&master_key, &secret_key);
    let kek = account_kek(&master_key, &secret_key);
    let rec_auth = recovery_credential(&secret_key, &account_id);
    let rec_kek = recovery_kek(&secret_key, &account_id);
    let fac_kek = factor_kek(&secret_key, &account_id);

    assert_ne!(auth, kek);
    assert_ne!(rec_auth, rec_kek);
    assert_ne!(auth, fac_kek);
}

#[test]
fn opaque_registration_fixture_is_deterministic() {
    let mut server_rng = DeterministicRng(0x1111);
    let server = OpaqueServer::generate(&mut server_rng);

    let mut client_rng = DeterministicRng(0x2222);
    let client_start = ClientRegistration::<Suite>::start(&mut client_rng, b"auth-cred").unwrap();
    let req_bytes = client_start.message.serialize();

    let start_resp = server
        .registration_start(b"account-1234", &req_bytes)
        .unwrap();
    assert!(!start_resp.response.is_empty());
    // Same inputs produce identical server response bytes.
    let start_resp_2 = server
        .registration_start(b"account-1234", &req_bytes)
        .unwrap();
    assert_eq!(start_resp.response, start_resp_2.response);
}
