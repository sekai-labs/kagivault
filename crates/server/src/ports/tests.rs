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

#[tokio::test]
async fn blob_store_writes_chunks_idempotently_in_sequence_order() {
    use kagivault_application::ports::BlobStorePort as _;

    let dir = tempfile::tempdir().unwrap();
    let store = LocalFsBlobStore::new(dir.path());

    store.put_chunk("att/item/att", 1, b"world").await.unwrap();
    store.put_chunk("att/item/att", 0, b"hello").await.unwrap();
    // Replaying a committed-but-unacknowledged chunk must not duplicate bytes.
    store.put_chunk("att/item/att", 0, b"hello").await.unwrap();
    store.put_chunk("att/item/att", 1, b"world").await.unwrap();
    assert_eq!(
        store.get_blob("att/item/att").await.unwrap(),
        b"helloworld".to_vec()
    );

    assert!(store.put_chunk("../escape", 0, b"x").await.is_err());
    assert!(store.get_blob("att/item/missing").await.is_err());

    store.delete_blob("att/item/att").await.unwrap();
    store.delete_blob("att/item/att").await.unwrap();
    assert!(store.get_blob("att/item/att").await.is_err());
}

#[tokio::test]
async fn rate_limiter_expires_and_caps_without_evicting_active_limits() {
    use kagivault_application::ports::RateLimiterPort as _;
    use kagivault_domain::{Seconds, Timestamp};

    let limiter = InMemoryRateLimiter::new(2);
    let now = Timestamp::from_secs(1_000);
    let window = Seconds::from_secs(60);

    assert!(limiter.check_and_record("a", 1, window, now).await.unwrap());
    assert!(!limiter.check_and_record("a", 1, window, now).await.unwrap());
    assert!(limiter.check_and_record("b", 1, window, now).await.unwrap());
    assert_eq!(limiter.tracked_keys(), 2);

    // Full of active windows: new keys fail closed and active limits persist.
    assert!(!limiter.check_and_record("c", 1, window, now).await.unwrap());
    assert_eq!(limiter.tracked_keys(), 2);
    assert!(!limiter.check_and_record("a", 1, window, now).await.unwrap());

    // After expiry, stale windows are pruned and keys receive fresh windows.
    let later = Timestamp::from_secs(1_060);
    assert!(
        limiter
            .check_and_record("c", 1, window, later)
            .await
            .unwrap()
    );
    assert!(
        limiter
            .check_and_record("a", 1, window, later)
            .await
            .unwrap()
    );
    assert_eq!(limiter.tracked_keys(), 2);
    assert!(
        !limiter
            .check_and_record("c", 1, window, later)
            .await
            .unwrap()
    );
}

#[test]
fn os_entropy_and_uuid_v7_work() {
    let mut buf = [0u8; 32];
    OsEntropy.fill(&mut buf).unwrap();
    assert_ne!(buf, [0u8; 32]);
    let id = UuidV7Generator.next_uuid();
    assert_eq!(id.get_version_num(), 7);
}
