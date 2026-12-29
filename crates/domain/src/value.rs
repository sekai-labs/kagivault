//! Shared opaque value objects.

use core::fmt;

/// A SHA-256 digest of a credential or single-use token.
///
/// The domain stores the digest and never the credential. Hashing belongs to
/// the application's crypto port; this type only carries the result.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretDigest([u8; 32]);

impl SecretDigest {
    /// Wraps a 32-byte digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretDigest(<32 bytes>)")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretDigest;

    #[test]
    fn debug_never_prints_digest_bytes() {
        let digest = SecretDigest::from_bytes([0xAB; 32]);
        assert_eq!(format!("{digest:?}"), "SecretDigest(<32 bytes>)");
        assert_eq!(digest.as_bytes(), &[0xAB; 32]);
    }
}
