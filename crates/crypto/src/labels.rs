//! Domain-separation labels and exact signature, HPKE, and grant bindings.
//!
//! Every byte layout here is fixed by `docs/crypto-design.md`. The writers
//! require an exactly sized caller-provided buffer and never allocate.

use crate::envelope::Purpose;
use crate::error::EnvelopeError;
use crate::ids::{KeyId, ObjectId, ScopeId};

/// HKDF `info` for the OPAQUE login credential.
pub const AUTH_KEY_LABEL: &[u8] = b"kagivault/auth/v1";
/// HKDF `info` for `account_kek`.
pub const ACCOUNT_KEY_LABEL: &[u8] = b"kagivault/account/v1";
/// HKDF `info` for the recovery OPAQUE password input.
pub const RECOVERY_AUTH_LABEL: &[u8] = b"kagivault/recovery-auth/v1";
/// HKDF `info` for `recovery_kek`.
pub const RECOVERY_KEY_LABEL: &[u8] = b"kagivault/recovery/v1";
/// HKDF `info` for `factor_kek`.
pub const SERVER_FACTORS_LABEL: &[u8] = b"kagivault/server-factors/v1";
/// HPKE `info` prefix for key grants.
pub const HPKE_GRANT_INFO_PREFIX: &[u8] = b"kagivault/hpke-grant/v1";
/// Ed25519 signature input prefix.
pub const SIGNATURE_PREFIX: &[u8] = b"KGSIG1";
/// Grant payload format version.
pub const GRANT_FORMAT_VERSION: u8 = 0x01;
/// Size of a recipient X25519 public key.
pub const RECIPIENT_KEY_LEN: usize = 32;

const ID_LEN: usize = 16;
const SIGNER_ID_LEN: usize = 16;

// grant_payload = format(1) || purpose(1) || scope(16) || object(16)
//              || key_id(16) || recipient(32) || key_version(4)
//              || wrapped_len(2) || wrapped_key
const GRANT_FIXED_LEN: usize = 1 + 1 + ID_LEN + ID_LEN + ID_LEN + RECIPIENT_KEY_LEN + 4 + 2;

/// Context bound identically into HPKE `info` and the signed grant payload.
///
/// Reusing one value for both encodings keeps the HPKE context and the
/// signature over the same scope, object, key, recipient, and version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantBinding {
    /// Purpose of the grant; [`Purpose::KeyGrant`] for key grants.
    pub purpose: Purpose,
    /// Owning aggregate: organization, project, environment, or account.
    pub scope_id: ScopeId,
    /// Shared resource: collection, project, environment, or account.
    pub object_id: ObjectId,
    /// Granted key.
    pub key_id: KeyId,
    /// Recipient X25519 public key.
    pub recipient_public_key: [u8; RECIPIENT_KEY_LEN],
    /// Version of the granted key.
    pub key_version: u32,
}

/// Length of the `KGSIG1` signature input for a payload of `payload_len`.
#[must_use]
pub const fn signature_input_len(payload_len: usize) -> usize {
    SIGNATURE_PREFIX.len() + 1 + SIGNER_ID_LEN + payload_len
}

/// Length of the HPKE `info` for a key grant.
#[must_use]
pub const fn hpke_info_len() -> usize {
    HPKE_GRANT_INFO_PREFIX.len() + 1 + ID_LEN + ID_LEN + ID_LEN + RECIPIENT_KEY_LEN + 4
}

/// Length of the grant payload for a wrapped key of `wrapped_len` bytes.
#[must_use]
pub const fn grant_payload_len(wrapped_len: usize) -> usize {
    GRANT_FIXED_LEN + wrapped_len
}

fn ensure_len(out: &[u8], required: usize) -> Result<(), EnvelopeError> {
    if out.len() != required {
        return Err(EnvelopeError::BufferSizeMismatch {
            required,
            actual: out.len(),
        });
    }
    Ok(())
}

fn put(out: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = *offset + bytes.len();
    out[*offset..end].copy_from_slice(bytes);
    *offset = end;
}

/// Writes `KGSIG1 || purpose || signer_id || payload` into `out`.
///
/// The signature must be computed over exactly these bytes.
pub fn write_signature_input(
    purpose: Purpose,
    signer_id: &[u8; SIGNER_ID_LEN],
    payload: &[u8],
    out: &mut [u8],
) -> Result<(), EnvelopeError> {
    ensure_len(out, signature_input_len(payload.len()))?;
    let mut offset = 0;
    put(out, &mut offset, SIGNATURE_PREFIX);
    put(out, &mut offset, &[purpose.as_u8()]);
    put(out, &mut offset, signer_id);
    put(out, &mut offset, payload);
    Ok(())
}

/// Writes the HPKE `info` for a grant.
pub fn write_hpke_info(binding: &GrantBinding, out: &mut [u8]) -> Result<(), EnvelopeError> {
    ensure_len(out, hpke_info_len())?;
    let mut offset = 0;
    put(out, &mut offset, HPKE_GRANT_INFO_PREFIX);
    put(out, &mut offset, &[binding.purpose.as_u8()]);
    put(out, &mut offset, binding.scope_id.as_bytes());
    put(out, &mut offset, binding.object_id.as_bytes());
    put(out, &mut offset, binding.key_id.as_bytes());
    put(out, &mut offset, &binding.recipient_public_key);
    put(out, &mut offset, &binding.key_version.to_be_bytes());
    Ok(())
}

/// Writes the fixed binary grant payload that is signed and stored.
///
/// A JSON API representation may carry only base64 of these exact bytes.
pub fn write_grant_payload(
    binding: &GrantBinding,
    wrapped_key: &[u8],
    out: &mut [u8],
) -> Result<(), EnvelopeError> {
    let wrapped_len =
        u16::try_from(wrapped_key.len()).map_err(|_| EnvelopeError::WrappedKeyTooLong {
            length: wrapped_key.len(),
        })?;
    ensure_len(out, grant_payload_len(wrapped_key.len()))?;
    let mut offset = 0;
    put(out, &mut offset, &[GRANT_FORMAT_VERSION]);
    put(out, &mut offset, &[binding.purpose.as_u8()]);
    put(out, &mut offset, binding.scope_id.as_bytes());
    put(out, &mut offset, binding.object_id.as_bytes());
    put(out, &mut offset, binding.key_id.as_bytes());
    put(out, &mut offset, &binding.recipient_public_key);
    put(out, &mut offset, &binding.key_version.to_be_bytes());
    put(out, &mut offset, &wrapped_len.to_be_bytes());
    put(out, &mut offset, wrapped_key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::NONCE_LEN;

    fn binding() -> GrantBinding {
        GrantBinding {
            purpose: Purpose::KeyGrant,
            scope_id: ScopeId::from_bytes([0x11; ID_LEN]),
            object_id: ObjectId::from_bytes([0x22; ID_LEN]),
            key_id: KeyId::from_bytes([0x33; ID_LEN]),
            recipient_public_key: [0x44; RECIPIENT_KEY_LEN],
            key_version: 0x0102_0304,
        }
    }

    #[test]
    fn labels_match_the_design_exactly() {
        assert_eq!(AUTH_KEY_LABEL, b"kagivault/auth/v1");
        assert_eq!(ACCOUNT_KEY_LABEL, b"kagivault/account/v1");
        assert_eq!(RECOVERY_AUTH_LABEL, b"kagivault/recovery-auth/v1");
        assert_eq!(RECOVERY_KEY_LABEL, b"kagivault/recovery/v1");
        assert_eq!(SERVER_FACTORS_LABEL, b"kagivault/server-factors/v1");
        assert_eq!(HPKE_GRANT_INFO_PREFIX, b"kagivault/hpke-grant/v1");
        assert_eq!(SIGNATURE_PREFIX, b"KGSIG1");
        assert_eq!(GRANT_FORMAT_VERSION, 0x01);
        assert_eq!(RECIPIENT_KEY_LEN, 32);
        assert_eq!(hpke_info_len(), 108);
        // The nonce is bound into the header, not into a label.
        assert_eq!(NONCE_LEN, 24);
    }

    #[test]
    fn signature_input_layout_is_exact() {
        let payload = [0xA5u8; 12];
        let signer = [0x5A; SIGNER_ID_LEN];
        let mut out = vec![0u8; signature_input_len(payload.len())];
        write_signature_input(Purpose::KeyGrant, &signer, &payload, &mut out).unwrap();
        assert_eq!(&out[0..6], b"KGSIG1");
        assert_eq!(out[6], 0x05);
        assert_eq!(&out[7..23], &signer);
        assert_eq!(&out[23..], &payload);
        assert_eq!(out.len(), 6 + 1 + 16 + 12);
    }

    #[test]
    fn signature_input_rejects_wrong_buffer_size() {
        let mut out = [0u8; 10];
        let err =
            write_signature_input(Purpose::KeyGrant, &[0; 16], &[0; 8], &mut out).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::BufferSizeMismatch {
                required: 31,
                actual: 10
            }
        );
    }

    #[test]
    fn hpke_info_layout_is_exact() {
        let mut out = vec![0u8; hpke_info_len()];
        write_hpke_info(&binding(), &mut out).unwrap();
        assert_eq!(&out[0..23], b"kagivault/hpke-grant/v1");
        assert_eq!(out[23], 0x05);
        assert_eq!(&out[24..40], &[0x11; 16]);
        assert_eq!(&out[40..56], &[0x22; 16]);
        assert_eq!(&out[56..72], &[0x33; 16]);
        assert_eq!(&out[72..104], &[0x44; 32]);
        assert_eq!(&out[104..108], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(out.len(), 108);
    }

    #[test]
    fn grant_payload_layout_is_exact() {
        let wrapped = [0xEEu8; 48];
        let mut out = vec![0u8; grant_payload_len(wrapped.len())];
        write_grant_payload(&binding(), &wrapped, &mut out).unwrap();
        assert_eq!(out[0], GRANT_FORMAT_VERSION);
        assert_eq!(out[1], 0x05);
        assert_eq!(&out[2..18], &[0x11; 16]);
        assert_eq!(&out[18..34], &[0x22; 16]);
        assert_eq!(&out[34..50], &[0x33; 16]);
        assert_eq!(&out[50..82], &[0x44; 32]);
        assert_eq!(&out[82..86], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(&out[86..88], &[0x00, 0x30]);
        assert_eq!(&out[88..], &wrapped);
        assert_eq!(grant_payload_len(48), 136);
    }

    #[test]
    fn grant_payload_rejects_oversized_wrapped_key() {
        let oversized = vec![0u8; usize::from(u16::MAX) + 1];
        let mut out = vec![0u8; grant_payload_len(oversized.len())];
        let err = write_grant_payload(&binding(), &oversized, &mut out).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::WrappedKeyTooLong {
                length: oversized.len()
            }
        );
    }

    #[test]
    fn grant_payload_distinguishes_every_bound_field() {
        let wrapped = [0x77u8; 48];
        let render = |binding: GrantBinding| {
            let mut out = vec![0u8; grant_payload_len(wrapped.len())];
            write_grant_payload(&binding, &wrapped, &mut out).unwrap();
            out
        };
        let base = render(binding());

        let mut changed = binding();
        changed.scope_id = ScopeId::from_bytes([0x99; 16]);
        assert_ne!(base, render(changed));

        let mut changed = binding();
        changed.object_id = ObjectId::from_bytes([0x99; 16]);
        assert_ne!(base, render(changed));

        let mut changed = binding();
        changed.key_id = KeyId::from_bytes([0x99; 16]);
        assert_ne!(base, render(changed));

        let mut changed = binding();
        changed.recipient_public_key = [0x99; RECIPIENT_KEY_LEN];
        assert_ne!(base, render(changed));

        let mut changed = binding();
        changed.key_version = 2;
        assert_ne!(base, render(changed));
    }

    #[test]
    fn hpke_info_and_grant_payload_share_the_same_binding_bytes() {
        let binding = binding();
        let mut info = vec![0u8; hpke_info_len()];
        write_hpke_info(&binding, &mut info).unwrap();
        let wrapped = [0xEEu8; 48];
        let mut payload = vec![0u8; grant_payload_len(wrapped.len())];
        write_grant_payload(&binding, &wrapped, &mut payload).unwrap();
        assert_eq!(info[23], payload[1]);
        assert_eq!(info[24..40], payload[2..18]);
        assert_eq!(info[40..56], payload[18..34]);
        assert_eq!(info[56..72], payload[34..50]);
        assert_eq!(info[72..104], payload[50..82]);
        assert_eq!(info[104..108], payload[82..86]);
    }
}
