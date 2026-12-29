//! TOTP (RFC 6238) and base32 helpers for authenticator-app second factors.
//!
//! Codes are six digits, 30-second steps, HMAC-SHA1. Factor material is kept
//! opaque to the application and encrypted at rest by `FactorCipherPort`.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const STEP_SECONDS: i64 = 30;
const DIGITS: u32 = 6;
const TOTP_MATERIAL_VERSION: u8 = 1;

/// Encodes bytes as RFC 4648 base32 without padding (authenticator-app format).
#[must_use]
pub fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 0x1F) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize],
        ));
    }
    out
}

/// Encodes TOTP factor material: last accepted step followed by the 20-byte secret.
#[must_use]
pub fn encode_totp_material(last_step: u64, secret: &[u8; 20]) -> [u8; 29] {
    let mut out = [0u8; 29];
    out[0] = TOTP_MATERIAL_VERSION;
    out[1..9].copy_from_slice(&last_step.to_be_bytes());
    out[9..29].copy_from_slice(secret);
    out
}

/// Decodes TOTP factor material, rejecting unknown versions.
#[must_use]
pub fn decode_totp_material(bytes: &[u8]) -> Option<(u64, [u8; 20])> {
    if bytes.len() != 29 || bytes[0] != TOTP_MATERIAL_VERSION {
        return None;
    }
    let last_step = u64::from_be_bytes(bytes[1..9].try_into().ok()?);
    let mut secret = [0u8; 20];
    secret.copy_from_slice(&bytes[9..29]);
    Some((last_step, secret))
}

/// Computes the six-digit TOTP code for a Unix timestamp.
#[must_use]
pub fn totp_code(secret: &[u8], unix_secs: i64) -> String {
    let step = u64::try_from(unix_secs.div_euclid(STEP_SECONDS)).unwrap_or(0);
    format!("{:0width$}", hotp(secret, step), width = DIGITS as usize)
}

/// Verifies a six-digit code within the current step and one adjacent step.
///
/// Returns the matched step when the code is valid and strictly newer than
/// `last_step`, preventing replay of an already accepted code.
#[must_use]
pub fn verify_totp(secret: &[u8], code: &str, unix_secs: i64, last_step: u64) -> Option<u64> {
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = i64::try_from(unix_secs.div_euclid(STEP_SECONDS)).ok()?;
    for delta in [-1i64, 0, 1] {
        let step = current + delta;
        if step < 0 {
            continue;
        }
        let step = u64::try_from(step).ok()?;
        if step <= last_step {
            continue;
        }
        let candidate = format!("{:0width$}", hotp(secret, step), width = DIGITS as usize);
        if constant_time_eq(candidate.as_bytes(), code.as_bytes()) {
            return Some(step);
        }
    }
    None
}

fn hotp(secret: &[u8], counter: u64) -> u32 {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(secret) else {
        return 0;
    };
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0F) as usize;
    let truncated = (u32::from(digest[offset] & 0x7F) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    truncated % 10u32.pow(DIGITS)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotp_matches_rfc_4226_vector() {
        let secret = b"12345678901234567890";
        assert_eq!(format!("{:06}", hotp(secret, 1)), "287082");
        assert_eq!(format!("{:06}", hotp(secret, 0)), "755224");
    }

    #[test]
    fn totp_accepts_current_and_prevents_replay() {
        let secret = b"12345678901234567890";
        let now = 59;
        let code = totp_code(secret, now);
        let step = verify_totp(secret, &code, now, 0).unwrap();
        assert_eq!(step, 1);
        assert!(verify_totp(secret, &code, now, step).is_none());
        assert!(verify_totp(secret, "000000", now, 0).is_none());
    }

    #[test]
    fn material_round_trips() {
        let secret = [7u8; 20];
        let encoded = encode_totp_material(42, &secret);
        assert_eq!(decode_totp_material(&encoded), Some((42, secret)));
        assert!(decode_totp_material(&encoded[..10]).is_none());
    }

    #[test]
    fn base32_encodes_without_padding() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(&[0u8; 20]).len(), 32);
    }
}
