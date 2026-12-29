//! Failure modes for header parsing and provider-independent encodings.
//!
//! Errors carry framing facts only. They never carry key material, plaintext,
//! ciphertext, or a distinguished failure that could act as a decryption
//! oracle.

use core::fmt;

/// A framing, size, or sequence violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Fewer than [`crate::envelope::HEADER_LEN`] bytes were supplied.
    HeaderTooShort { actual: usize },
    /// The body after the header is smaller than an AEAD tag.
    BodyTooShort { actual: usize },
    /// The four magic bytes are not `KGV1`.
    BadMagic,
    /// The format version is not the one version this build accepts.
    UnsupportedFormatVersion(u8),
    /// The suite identifier is not the one suite this build accepts.
    UnsupportedSuite(u8),
    /// The purpose byte is not assigned.
    UnknownPurpose(u8),
    /// The purpose is not an AEAD purpose and cannot appear in a `KGV1`
    /// envelope header.
    PurposeNotAead(u8),
    /// A reserved flag bit is set.
    UnsupportedFlags(u8),
    /// A chunk arrived after a chunk that was already missing.
    SequenceGap { expected: u64, found: u64 },
    /// A chunk index was already consumed.
    DuplicateSequence { expected: u64, found: u64 },
    /// Data arrived after the final chunk.
    ChunkAfterFinal,
    /// Input ended before a chunk carried the final flag.
    MissingFinalChunk,
    /// The next chunk index would exceed `u64::MAX`.
    SequenceExhausted,
    /// The caller-provided output buffer has the wrong exact size.
    BufferSizeMismatch { required: usize, actual: usize },
    /// A wrapped key does not fit the two-byte length field.
    WrappedKeyTooLong { length: usize },
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooShort { actual } => {
                write!(f, "envelope header shorter than 92 bytes: {actual}")
            }
            Self::BodyTooShort { actual } => {
                write!(f, "envelope body shorter than an AEAD tag: {actual}")
            }
            Self::BadMagic => f.write_str("envelope magic is not KGV1"),
            Self::UnsupportedFormatVersion(version) => {
                write!(f, "unsupported envelope format version: {version}")
            }
            Self::UnsupportedSuite(suite) => write!(f, "unsupported envelope suite: {suite}"),
            Self::UnknownPurpose(purpose) => write!(f, "unknown envelope purpose: {purpose}"),
            Self::PurposeNotAead(purpose) => {
                write!(f, "purpose {purpose} is not an AEAD envelope purpose")
            }
            Self::UnsupportedFlags(flags) => {
                write!(f, "unsupported envelope flags: {flags:#04x}")
            }
            Self::SequenceGap { expected, found } => {
                write!(f, "chunk sequence gap: expected {expected}, found {found}")
            }
            Self::DuplicateSequence { expected, found } => {
                write!(
                    f,
                    "duplicate chunk sequence: expected {expected}, found {found}"
                )
            }
            Self::ChunkAfterFinal => f.write_str("chunk arrived after the final chunk"),
            Self::MissingFinalChunk => f.write_str("input ended before the final chunk"),
            Self::SequenceExhausted => f.write_str("chunk sequence exhausted"),
            Self::BufferSizeMismatch { required, actual } => {
                write!(f, "buffer must be exactly {required} bytes, got {actual}")
            }
            Self::WrappedKeyTooLong { length } => {
                write!(f, "wrapped key length {length} exceeds the two-byte field")
            }
        }
    }
}

impl core::error::Error for EnvelopeError {}

#[cfg(test)]
mod tests {
    use super::EnvelopeError;

    #[test]
    fn display_reports_framing_facts_only() {
        assert_eq!(
            EnvelopeError::SequenceGap {
                expected: 2,
                found: 5
            }
            .to_string(),
            "chunk sequence gap: expected 2, found 5"
        );
        assert_eq!(
            EnvelopeError::BufferSizeMismatch {
                required: 8,
                actual: 4
            }
            .to_string(),
            "buffer must be exactly 8 bytes, got 4"
        );
    }
}
