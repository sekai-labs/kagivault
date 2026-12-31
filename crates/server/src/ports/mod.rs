//! Production port implementations for `kagivault-application`.

pub mod crypto;
pub mod runtime;
pub mod smtp;
#[cfg(test)]
mod tests;

pub use crypto::{
    CryptoEnvelopeValidator, CryptoFactorCipher, CryptoGrantVerifier, CryptoKeyBundleVerifier,
    CryptoOpaqueServer, Sha256TokenHasher,
};
pub use runtime::{
    InMemoryRateLimiter, LocalFsBlobStore, OsEntropy, SinkMailer, SystemClock, UuidV7Generator,
};
pub use smtp::SmtpMailer;
