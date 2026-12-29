//! The `KGV1` envelope header and chunk-sequence validation.
//!
//! The header is 92 bytes and is used verbatim as AEAD associated data. This
//! module encodes and validates framing only; encryption and authentication
//! belong to a provider that passes the Phase 2 audit-evidence gate.

use crate::error::EnvelopeError;
use crate::ids::{KeyId, ObjectId, ScopeId};

/// Magic bytes at offset 0.
pub const MAGIC: [u8; 4] = *b"KGV1";
/// The only accepted format version.
pub const FORMAT_VERSION: u8 = 0x01;
/// Identifier of the suite defined in `docs/crypto-design.md`.
pub const SUITE: u8 = 0x01;
/// Size of the authenticated header used as AEAD associated data.
pub const HEADER_LEN: usize = 92;
/// Size of the Poly1305 authentication tag appended to ciphertext.
pub const TAG_LEN: usize = 16;
/// Size of the random nonce carried in the header.
pub const NONCE_LEN: usize = 24;

const OFF_FORMAT: usize = 4;
const OFF_SUITE: usize = 5;
const OFF_PURPOSE: usize = 6;
const OFF_FLAGS: usize = 7;
const OFF_KEY_ID: usize = 8;
const OFF_SCOPE_ID: usize = 24;
const OFF_OBJECT_ID: usize = 40;
const OFF_KEY_VERSION: usize = 56;
const OFF_SEQUENCE: usize = 60;
const OFF_NONCE: usize = 68;

/// Purpose byte separating envelope and grant uses.
///
/// [`Purpose::KeyGrant`] is bound into HPKE `info` and `KGSIG1` signature
/// inputs only; it is never a `KGV1` AEAD header purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Purpose {
    /// Account Key wrapped under `account_kek`.
    AccountKeyWrap = 0x01,
    /// Symmetric key wrapping (vault, collection, item, attachment, project,
    /// environment, or secret version key).
    KeyWrap = 0x02,
    /// Item plaintext encrypted under an item key.
    ItemContent = 0x03,
    /// Attachment plaintext chunk encrypted under an attachment key.
    AttachmentChunk = 0x04,
    /// HPKE key grant; not an AEAD header purpose.
    KeyGrant = 0x05,
    /// Account Key wrapped under `recovery_kek`.
    RecoveryWrap = 0x06,
    /// Secret version plaintext encrypted under a version key.
    InfrastructureSecret = 0x07,
    /// Server-held login factor encrypted under `factor_kek`.
    ServerFactor = 0x08,
}

impl Purpose {
    /// Every defined purpose.
    pub const ALL: [Self; 8] = [
        Self::AccountKeyWrap,
        Self::KeyWrap,
        Self::ItemContent,
        Self::AttachmentChunk,
        Self::KeyGrant,
        Self::RecoveryWrap,
        Self::InfrastructureSecret,
        Self::ServerFactor,
    ];

    /// Returns the wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a wire byte; unassigned values are rejected.
    pub const fn from_u8(value: u8) -> Result<Self, EnvelopeError> {
        match value {
            0x01 => Ok(Self::AccountKeyWrap),
            0x02 => Ok(Self::KeyWrap),
            0x03 => Ok(Self::ItemContent),
            0x04 => Ok(Self::AttachmentChunk),
            0x05 => Ok(Self::KeyGrant),
            0x06 => Ok(Self::RecoveryWrap),
            0x07 => Ok(Self::InfrastructureSecret),
            0x08 => Ok(Self::ServerFactor),
            other => Err(EnvelopeError::UnknownPurpose(other)),
        }
    }

    /// Whether the purpose may appear in a `KGV1` envelope header.
    #[must_use]
    pub const fn is_aead(self) -> bool {
        !matches!(self, Self::KeyGrant)
    }
}

/// Envelope flag bits. Only bit 0 is assigned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Flags(u8);

impl Flags {
    /// No bits set.
    pub const NONE: Self = Self(0);
    /// Bit 0: this object or chunk is the final one.
    pub const FINAL: Self = Self(0x01);

    const SUPPORTED: u8 = Self::FINAL.0;

    /// Parses a flag byte, rejecting reserved bits.
    pub const fn from_byte(bits: u8) -> Result<Self, EnvelopeError> {
        if bits & !Self::SUPPORTED != 0 {
            Err(EnvelopeError::UnsupportedFlags(bits))
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns the wire byte.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether the final bit is set.
    #[must_use]
    pub const fn is_final(self) -> bool {
        self.0 & Self::FINAL.0 != 0
    }
}

/// Decoded `KGV1` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Envelope purpose; always an AEAD purpose.
    pub purpose: Purpose,
    /// Assigned flag bits.
    pub flags: Flags,
    /// Identifier of the AEAD key.
    pub key_id: KeyId,
    /// Identifier of the owning aggregate.
    pub scope_id: ScopeId,
    /// Identifier of the wrapped or encrypted entity.
    pub object_id: ObjectId,
    /// Version of the AEAD key.
    pub key_version: u32,
    /// Chunk index, or 0 for a single object.
    pub sequence: u64,
    /// Random 192-bit nonce.
    pub nonce: [u8; NONCE_LEN],
}

impl Header {
    /// Builds a header, rejecting non-AEAD purposes.
    #[allow(
        clippy::too_many_arguments,
        reason = "constructor mirrors the eight envelope header fields in wire order"
    )]
    pub fn new(
        purpose: Purpose,
        flags: Flags,
        key_id: KeyId,
        scope_id: ScopeId,
        object_id: ObjectId,
        key_version: u32,
        sequence: u64,
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self, EnvelopeError> {
        if !purpose.is_aead() {
            return Err(EnvelopeError::PurposeNotAead(purpose.as_u8()));
        }
        Ok(Self {
            purpose,
            flags,
            key_id,
            scope_id,
            object_id,
            key_version,
            sequence,
            nonce,
        })
    }

    /// Builds a single-object header: sequence 0 with the final flag.
    pub fn single(
        purpose: Purpose,
        key_id: KeyId,
        scope_id: ScopeId,
        object_id: ObjectId,
        key_version: u32,
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self, EnvelopeError> {
        Self::new(
            purpose,
            Flags::FINAL,
            key_id,
            scope_id,
            object_id,
            key_version,
            0,
            nonce,
        )
    }

    /// Encodes the header. The returned bytes are the AEAD associated data.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[OFF_FORMAT] = FORMAT_VERSION;
        out[OFF_SUITE] = SUITE;
        out[OFF_PURPOSE] = self.purpose.as_u8();
        out[OFF_FLAGS] = self.flags.bits();
        out[OFF_KEY_ID..OFF_KEY_ID + 16].copy_from_slice(self.key_id.as_bytes());
        out[OFF_SCOPE_ID..OFF_SCOPE_ID + 16].copy_from_slice(self.scope_id.as_bytes());
        out[OFF_OBJECT_ID..OFF_OBJECT_ID + 16].copy_from_slice(self.object_id.as_bytes());
        out[OFF_KEY_VERSION..OFF_KEY_VERSION + 4].copy_from_slice(&self.key_version.to_be_bytes());
        out[OFF_SEQUENCE..OFF_SEQUENCE + 8].copy_from_slice(&self.sequence.to_be_bytes());
        out[OFF_NONCE..HEADER_LEN].copy_from_slice(&self.nonce);
        out
    }

    /// Parses only the header, ignoring any following bytes.
    ///
    /// Sealing needs this before a tag exists. Unknown versions, suites,
    /// purposes, reserved flag bits, and truncated inputs are rejected rather
    /// than interpreted.
    pub fn decode_prefix(input: &[u8]) -> Result<Self, EnvelopeError> {
        if input.len() < HEADER_LEN {
            return Err(EnvelopeError::HeaderTooShort {
                actual: input.len(),
            });
        }
        if input[0..4] != MAGIC {
            return Err(EnvelopeError::BadMagic);
        }
        let format_version = input[OFF_FORMAT];
        if format_version != FORMAT_VERSION {
            return Err(EnvelopeError::UnsupportedFormatVersion(format_version));
        }
        let suite = input[OFF_SUITE];
        if suite != SUITE {
            return Err(EnvelopeError::UnsupportedSuite(suite));
        }
        let purpose = Purpose::from_u8(input[OFF_PURPOSE])?;
        if !purpose.is_aead() {
            return Err(EnvelopeError::PurposeNotAead(purpose.as_u8()));
        }
        let flags = Flags::from_byte(input[OFF_FLAGS])?;

        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&input[OFF_KEY_ID..OFF_KEY_ID + 16]);
        let mut scope_id = [0u8; 16];
        scope_id.copy_from_slice(&input[OFF_SCOPE_ID..OFF_SCOPE_ID + 16]);
        let mut object_id = [0u8; 16];
        object_id.copy_from_slice(&input[OFF_OBJECT_ID..OFF_OBJECT_ID + 16]);
        let mut version_bytes = [0u8; 4];
        version_bytes.copy_from_slice(&input[OFF_KEY_VERSION..OFF_KEY_VERSION + 4]);
        let mut sequence_bytes = [0u8; 8];
        sequence_bytes.copy_from_slice(&input[OFF_SEQUENCE..OFF_SEQUENCE + 8]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&input[OFF_NONCE..HEADER_LEN]);

        Ok(Self {
            purpose,
            flags,
            key_id: KeyId::from_bytes(key_id),
            scope_id: ScopeId::from_bytes(scope_id),
            object_id: ObjectId::from_bytes(object_id),
            key_version: u32::from_be_bytes(version_bytes),
            sequence: u64::from_be_bytes(sequence_bytes),
            nonce,
        })
    }

    /// Parses a header and returns it with the remaining ciphertext and tag.
    ///
    /// Unknown versions, suites, purposes, reserved flag bits, and truncated
    /// inputs are rejected rather than interpreted.
    pub fn decode(input: &[u8]) -> Result<(Self, &[u8]), EnvelopeError> {
        if input.len() < HEADER_LEN {
            return Err(EnvelopeError::HeaderTooShort {
                actual: input.len(),
            });
        }
        let body = &input[HEADER_LEN..];
        if body.len() < TAG_LEN {
            return Err(EnvelopeError::BodyTooShort { actual: body.len() });
        }
        let header = Self::decode_prefix(input)?;
        Ok((header, body))
    }
}

/// Streaming validator for chunk sequence numbers and the final flag.
///
/// A single object is sequence 0 with the final flag. An attachment uses
/// consecutive sequences starting at 0 and sets the final flag only on the
/// last chunk. Gaps, duplicates, data after the final chunk, and a missing
/// final chunk are rejected.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChunkValidator {
    next: u64,
    final_seen: bool,
}

impl ChunkValidator {
    /// Creates a validator expecting sequence 0.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: 0,
            final_seen: false,
        }
    }

    /// Accepts the next chunk header's sequence and flags.
    pub fn accept(&mut self, sequence: u64, flags: Flags) -> Result<(), EnvelopeError> {
        if self.final_seen {
            return Err(EnvelopeError::ChunkAfterFinal);
        }
        if sequence != self.next {
            return if sequence > self.next {
                Err(EnvelopeError::SequenceGap {
                    expected: self.next,
                    found: sequence,
                })
            } else {
                Err(EnvelopeError::DuplicateSequence {
                    expected: self.next,
                    found: sequence,
                })
            };
        }
        if flags.is_final() {
            self.final_seen = true;
        } else {
            self.next = self
                .next
                .checked_add(1)
                .ok_or(EnvelopeError::SequenceExhausted)?;
        }
        Ok(())
    }

    /// Require that a final chunk was seen.
    pub fn finish(&self) -> Result<(), EnvelopeError> {
        if self.final_seen {
            Ok(())
        } else {
            Err(EnvelopeError::MissingFinalChunk)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; NONCE_LEN] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    ];

    fn sample(purpose: Purpose) -> Header {
        Header::new(
            purpose,
            Flags::NONE,
            KeyId::from_bytes([0x01; 16]),
            ScopeId::from_bytes([0x02; 16]),
            ObjectId::from_bytes([0x03; 16]),
            0x0102_0304,
            0x0506_0708_090A_0B0C,
            NONCE,
        )
        .unwrap()
    }

    fn encoded(purpose: Purpose) -> [u8; HEADER_LEN] {
        sample(purpose).encode()
    }

    #[test]
    fn round_trips_every_aead_purpose() {
        for purpose in Purpose::ALL {
            if !purpose.is_aead() {
                continue;
            }
            let header = sample(purpose);
            let mut envelope = Vec::from(header.encode());
            envelope.extend_from_slice(&[0xAA; TAG_LEN]);
            let (decoded, body) = Header::decode(&envelope).unwrap();
            assert_eq!(decoded, header);
            assert_eq!(body, &[0xAA; TAG_LEN]);
        }
    }

    #[test]
    fn fixed_offsets_match_the_format() {
        let bytes = encoded(Purpose::ItemContent);
        assert_eq!(&bytes[0..4], b"KGV1");
        assert_eq!(bytes[OFF_FORMAT], 0x01);
        assert_eq!(bytes[OFF_SUITE], 0x01);
        assert_eq!(bytes[OFF_PURPOSE], 0x03);
        assert_eq!(bytes[OFF_FLAGS], 0x00);
        assert_eq!(&bytes[OFF_KEY_ID..OFF_KEY_ID + 16], &[0x01; 16]);
        assert_eq!(&bytes[OFF_SCOPE_ID..OFF_SCOPE_ID + 16], &[0x02; 16]);
        assert_eq!(&bytes[OFF_OBJECT_ID..OFF_OBJECT_ID + 16], &[0x03; 16]);
        assert_eq!(
            &bytes[OFF_KEY_VERSION..OFF_KEY_VERSION + 4],
            &[0x01, 0x02, 0x03, 0x04]
        );
        assert_eq!(
            &bytes[OFF_SEQUENCE..OFF_SEQUENCE + 8],
            &[0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C]
        );
        assert_eq!(&bytes[OFF_NONCE..HEADER_LEN], &NONCE);
        assert_eq!(HEADER_LEN, 92);
    }

    #[test]
    fn single_object_uses_sequence_zero_and_final_flag() {
        let header = Header::single(
            Purpose::InfrastructureSecret,
            KeyId::from_bytes([1; 16]),
            ScopeId::from_bytes([2; 16]),
            ObjectId::from_bytes([3; 16]),
            1,
            NONCE,
        )
        .unwrap();
        assert_eq!(header.sequence, 0);
        assert!(header.flags.is_final());
        assert_eq!(header.encode()[OFF_FLAGS], 0x01);
    }

    #[test]
    fn key_grant_is_not_an_envelope_purpose() {
        let err = Header::new(
            Purpose::KeyGrant,
            Flags::FINAL,
            KeyId::ZERO,
            ScopeId::ZERO,
            ObjectId::ZERO,
            1,
            0,
            NONCE,
        )
        .unwrap_err();
        assert_eq!(err, EnvelopeError::PurposeNotAead(0x05));

        let mut bytes = encoded(Purpose::KeyWrap);
        bytes[OFF_PURPOSE] = 0x05;
        let mut envelope = Vec::from(bytes);
        envelope.extend_from_slice(&[0u8; TAG_LEN]);
        assert_eq!(
            Header::decode(&envelope).unwrap_err(),
            EnvelopeError::PurposeNotAead(0x05)
        );
    }

    #[test]
    fn rejects_every_bad_magic_byte() {
        for index in 0..4 {
            let mut bytes = encoded(Purpose::KeyWrap);
            bytes[index] ^= 0xFF;
            let mut envelope = Vec::from(bytes);
            envelope.extend_from_slice(&[0u8; TAG_LEN]);
            assert_eq!(
                Header::decode(&envelope).unwrap_err(),
                EnvelopeError::BadMagic
            );
        }
    }

    #[test]
    fn rejects_unknown_format_suite_purpose_and_flags() {
        let cases: [(usize, u8, EnvelopeError); 4] = [
            (
                OFF_FORMAT,
                0x02,
                EnvelopeError::UnsupportedFormatVersion(0x02),
            ),
            (OFF_SUITE, 0x02, EnvelopeError::UnsupportedSuite(0x02)),
            (OFF_PURPOSE, 0x09, EnvelopeError::UnknownPurpose(0x09)),
            (OFF_FLAGS, 0x02, EnvelopeError::UnsupportedFlags(0x02)),
        ];
        for (offset, value, expected) in cases {
            let mut bytes = encoded(Purpose::KeyWrap);
            bytes[offset] = value;
            let mut envelope = Vec::from(bytes);
            envelope.extend_from_slice(&[0u8; TAG_LEN]);
            assert_eq!(Header::decode(&envelope).unwrap_err(), expected);
        }
    }

    #[test]
    fn decode_prefix_accepts_a_header_without_a_body() {
        let bytes = encoded(Purpose::KeyWrap);
        let header = Header::decode_prefix(&bytes).unwrap();
        assert_eq!(header, sample(Purpose::KeyWrap));
        assert_eq!(
            Header::decode(&bytes).unwrap_err(),
            EnvelopeError::BodyTooShort { actual: 0 }
        );
        assert_eq!(
            Header::decode_prefix(&bytes[..HEADER_LEN - 1]).unwrap_err(),
            EnvelopeError::HeaderTooShort {
                actual: HEADER_LEN - 1
            }
        );
    }

    #[test]
    fn rejects_short_header_and_short_body() {
        let bytes = encoded(Purpose::KeyWrap);
        assert_eq!(
            Header::decode(&bytes[..HEADER_LEN - 1]).unwrap_err(),
            EnvelopeError::HeaderTooShort {
                actual: HEADER_LEN - 1
            }
        );
        assert_eq!(
            Header::decode(&bytes).unwrap_err(),
            EnvelopeError::BodyTooShort { actual: 0 }
        );
        let mut short_body = Vec::from(bytes);
        short_body.extend_from_slice(&[0u8; TAG_LEN - 1]);
        assert_eq!(
            Header::decode(&short_body).unwrap_err(),
            EnvelopeError::BodyTooShort {
                actual: TAG_LEN - 1
            }
        );
        let mut exact = Vec::from(bytes);
        exact.extend_from_slice(&[0u8; TAG_LEN]);
        let (_, body) = Header::decode(&exact).unwrap();
        assert_eq!(body.len(), TAG_LEN);
    }

    #[test]
    fn opaque_fields_are_framed_verbatim() {
        let header = sample(Purpose::ItemContent);
        let mut bytes = header.encode();
        bytes[OFF_KEY_ID] ^= 0x80;
        bytes[OFF_SCOPE_ID] ^= 0x40;
        bytes[OFF_OBJECT_ID] ^= 0x20;
        bytes[OFF_KEY_VERSION] = 0xFF;
        bytes[OFF_SEQUENCE] = 0xFF;
        bytes[OFF_NONCE] = 0xEE;
        let mut envelope = Vec::from(bytes);
        envelope.extend_from_slice(&[0u8; TAG_LEN]);
        let (decoded, _) = Header::decode(&envelope).unwrap();
        assert_ne!(decoded.key_id, header.key_id);
        assert_ne!(decoded.scope_id, header.scope_id);
        assert_ne!(decoded.object_id, header.object_id);
        assert_eq!(decoded.key_version, 0xFF02_0304);
        assert_eq!(decoded.sequence, 0xFF06_0708_090A_0B0C);
        assert_eq!(decoded.nonce[0], 0xEE);
        assert_eq!(decoded.nonce[1..], NONCE[1..]);
    }

    #[test]
    fn flag_bits_are_restricted_to_the_final_bit() {
        assert_eq!(Flags::from_byte(0x00).unwrap(), Flags::NONE);
        assert_eq!(Flags::from_byte(0x01).unwrap(), Flags::FINAL);
        assert_eq!(Flags::from_byte(0x01).unwrap().bits(), 0x01);
        assert!(Flags::from_byte(0x01).unwrap().is_final());
        assert_eq!(
            Flags::from_byte(0x03).unwrap_err(),
            EnvelopeError::UnsupportedFlags(0x03)
        );
    }

    #[test]
    fn chunk_validator_accepts_contiguous_chunks_and_final() {
        let mut validator = ChunkValidator::new();
        validator.accept(0, Flags::NONE).unwrap();
        validator.accept(1, Flags::NONE).unwrap();
        assert_eq!(
            validator.finish().unwrap_err(),
            EnvelopeError::MissingFinalChunk
        );
        validator.accept(2, Flags::FINAL).unwrap();
        validator.finish().unwrap();
    }

    #[test]
    fn chunk_validator_accepts_single_chunk() {
        let mut validator = ChunkValidator::new();
        validator.accept(0, Flags::FINAL).unwrap();
        validator.finish().unwrap();
    }

    #[test]
    fn chunk_validator_rejects_gap_duplicate_and_early_final() {
        let mut validator = ChunkValidator::new();
        assert_eq!(
            validator.accept(1, Flags::NONE).unwrap_err(),
            EnvelopeError::SequenceGap {
                expected: 0,
                found: 1
            }
        );
        validator.accept(0, Flags::NONE).unwrap();
        assert_eq!(
            validator.accept(0, Flags::NONE).unwrap_err(),
            EnvelopeError::DuplicateSequence {
                expected: 1,
                found: 0
            }
        );
        validator.accept(1, Flags::FINAL).unwrap();
        assert_eq!(
            validator.accept(2, Flags::FINAL).unwrap_err(),
            EnvelopeError::ChunkAfterFinal
        );
    }

    #[test]
    fn chunk_validator_rejects_sequence_overflow() {
        let mut validator = ChunkValidator {
            next: u64::MAX,
            final_seen: false,
        };
        assert_eq!(
            validator.accept(u64::MAX, Flags::NONE).unwrap_err(),
            EnvelopeError::SequenceExhausted
        );
        let mut terminal = ChunkValidator {
            next: u64::MAX,
            final_seen: false,
        };
        terminal.accept(u64::MAX, Flags::FINAL).unwrap();
        terminal.finish().unwrap();
    }
}
