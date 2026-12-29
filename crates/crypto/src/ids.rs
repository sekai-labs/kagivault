//! Typed 128-bit identifiers used by the envelope and grant encodings.

use core::fmt;

macro_rules! define_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name([u8; 16]);

        impl $name {
            /// The all-zero identifier, used where a field is absent.
            pub const ZERO: Self = Self([0; 16]);

            /// Wraps 16 raw bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// Returns the raw bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// Consumes the identifier and returns the raw bytes.
            #[must_use]
            pub const fn into_bytes(self) -> [u8; 16] {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))?;
                f.write_str("(")?;
                for byte in &self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }
    };
}

define_id!(KeyId, "Identifier of a symmetric or granted key.");
define_id!(
    ScopeId,
    "Identifier of the aggregate that owns an envelope."
);
define_id!(ObjectId, "Identifier of the wrapped or encrypted entity.");

#[cfg(test)]
mod tests {
    use super::{KeyId, ObjectId, ScopeId};

    #[test]
    fn raw_bytes_round_trip() {
        let bytes = [0xAB; 16];
        assert_eq!(KeyId::from_bytes(bytes).into_bytes(), bytes);
        assert_eq!(ScopeId::from_bytes(bytes).as_bytes(), &bytes);
        assert_eq!(ObjectId::from_bytes(bytes), ObjectId::from_bytes(bytes));
    }

    #[test]
    fn zero_is_default_and_distinct_from_a_non_zero_id() {
        assert_eq!(KeyId::default(), KeyId::ZERO);
        assert_eq!(KeyId::ZERO.as_bytes(), &[0; 16]);
        assert_ne!(KeyId::ZERO, KeyId::from_bytes([1; 16]));
    }

    #[test]
    fn debug_renders_hex() {
        let id = ObjectId::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ]);
        assert_eq!(
            format!("{id:?}"),
            "ObjectId(000102030405060708090a0b0c0d0e0f)"
        );
    }
}
