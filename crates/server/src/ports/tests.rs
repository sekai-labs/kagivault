//! Unit tests for server production port implementations.

use kagivault_application::ports::{
    Entropy, FactorCipherPort, IdGenerator, OpaqueServerPort, TokenHasher,
};

use super::*;
use crate::secret::SecretBytes;

#[test]
fn factor_cipher_round_trips_and_token_hasher_is_32_bytes() {
    let cipher = CryptoFactorCipher::new(SecretBytes::new([0x42; 32]), [0x11; 16]);
    let encrypted = cipher.encrypt_factor(1, b"totp-seed").unwrap();
    assert_ne!(encrypted, b"totp-seed");
    let decrypted = cipher.decrypt_factor(1, &encrypted).unwrap();
    assert_eq!(decrypted, b"totp-seed");

    let digest = Sha256TokenHasher.sha256(b"session-token");
    assert_ne!(digest.as_bytes(), &[0u8; 32]);
}

#[test]
fn opaque_server_port_generates_and_rejects_bad_input() {
    let server = CryptoOpaqueServer::generate().unwrap();
    assert!(server.registration_start(b"id", b"bad").is_err());
    let restored = CryptoOpaqueServer::deserialize(&server.serialize()).unwrap();
    assert_eq!(restored.serialize(), server.serialize());
}

#[test]
fn os_entropy_and_uuid_v7_work() {
    let mut buf = [0u8; 32];
    OsEntropy.fill(&mut buf).unwrap();
    assert_ne!(buf, [0u8; 32]);
    let id = UuidV7Generator.next_uuid();
    assert_eq!(id.get_version_num(), 7);
}
