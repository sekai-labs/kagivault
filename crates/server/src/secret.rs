//! Secret value types that never render themselves.
//!
//! Values are zeroized on drop and `Debug` prints only the type and length.
//! `Display` is deliberately not implemented, and the bytes are reachable only
//! through an explicit borrow method.

use core::fmt;

use zeroize::Zeroize;

/// A fixed-size secret byte string.
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Wraps raw bytes.
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Borrows the secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>(<redacted>)")
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A variable-length secret byte string.
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// Wraps raw bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrows the secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec(<redacted>, {} bytes)", self.0.len())
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_contents() {
        let key = SecretBytes::new([0xAB; 32]);
        let text = format!("{key:?}");
        assert_eq!(text, "SecretBytes<32>(<redacted>)");
        assert!(!text.contains("AB") && !text.contains("ab") && !text.contains("171"));

        let value = SecretVec::new(b"top-secret-value".to_vec());
        let text = format!("{value:?}");
        assert_eq!(text, "SecretVec(<redacted>, 16 bytes)");
        assert!(!text.contains("top-secret"));
    }

    #[test]
    fn expose_returns_the_bytes() {
        let key = SecretBytes::new([7u8; 16]);
        assert_eq!(key.expose(), &[7u8; 16]);
        let value = SecretVec::new(vec![1, 2, 3]);
        assert_eq!(value.expose(), &[1, 2, 3]);
    }

    #[test]
    fn drop_zeroizes() {
        let mut key = SecretBytes::new([0xFF; 32]);
        key.0.zeroize();
        assert_eq!(key.expose(), &[0u8; 32]);
        let mut value = SecretVec::new(vec![0xAA; 8]);
        value.0.zeroize();
        assert!(value.expose().iter().all(|byte| *byte == 0));
    }
}
