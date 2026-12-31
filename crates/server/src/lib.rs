//! Composition root for the Kagivault server.
//!
//! Phase 2 provides startup configuration validation and non-debuggable secret
//! types; Phase 3 adds the cryptographic, clock, entropy, mailer, rate-limiter,
//! and operator port implementations.

pub mod config;
pub mod opaque_setup;
pub mod operator;
pub mod outbox;
pub mod ports;
pub mod secret;

pub use config::{Config, ConfigError, MailConfig, MailTlsMode};
pub use kagivault_adapters_http::{AppState, router as http_router};
pub use ports::{
    CryptoEnvelopeValidator, CryptoFactorCipher, CryptoGrantVerifier, CryptoKeyBundleVerifier,
    CryptoOpaqueServer, InMemoryRateLimiter, LocalFsBlobStore, OsEntropy, Sha256TokenHasher,
    SinkMailer, SmtpMailer, SystemClock, UuidV7Generator,
};
pub use secret::{SecretBytes, SecretVec};
