//! HKDF-SHA256 key separation and Argon2id password stretching.
//!
//! Labels are the exact values from `docs/crypto-design.md`; every derivation
//! names its purpose and no output is reused across purposes.

use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::labels::{
    ACCOUNT_KEY_LABEL, AUTH_KEY_LABEL, RECOVERY_AUTH_LABEL, RECOVERY_KEY_LABEL,
    SERVER_FACTORS_LABEL,
};

/// Length of every derived key.
pub const DERIVED_KEY_LEN: usize = 32;
/// Argon2id memory cost in KiB (64 MiB).
pub const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
/// Argon2id iteration count.
pub const ARGON2_ITERATIONS: u32 = 3;
/// Argon2id parallelism.
pub const ARGON2_PARALLELISM: u32 = 1;
/// Argon2id salt length.
pub const ARGON2_SALT_LEN: usize = 16;

/// A derived 256-bit key.
pub type DerivedKey = [u8; DERIVED_KEY_LEN];

/// Failure to stretch a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordError {
    /// The password was empty.
    EmptyPassword,
    /// The Argon2 parameters or output were rejected.
    InvalidParameters,
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPassword => f.write_str("password is empty"),
            Self::InvalidParameters => f.write_str("invalid Argon2 parameters"),
        }
    }
}

impl core::error::Error for PasswordError {}

fn derive_label(label: &[u8], ikm: &[u8], salt: &[u8]) -> DerivedKey {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; DERIVED_KEY_LEN];
    hkdf.expand(label, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Derives the OPAQUE login credential from the master key.
#[must_use]
pub fn auth_credential(master_key: &[u8], secret_key: &[u8; 32]) -> DerivedKey {
    derive_label(AUTH_KEY_LABEL, master_key, secret_key)
}

/// Derives `account_kek` from the master key.
#[must_use]
pub fn account_kek(master_key: &[u8], secret_key: &[u8; 32]) -> DerivedKey {
    derive_label(ACCOUNT_KEY_LABEL, master_key, secret_key)
}

/// Derives the recovery OPAQUE password input.
#[must_use]
pub fn recovery_credential(recovery_key: &[u8], account_id: &[u8; 16]) -> DerivedKey {
    derive_label(RECOVERY_AUTH_LABEL, recovery_key, account_id)
}

/// Derives `recovery_kek`.
#[must_use]
pub fn recovery_kek(recovery_key: &[u8], account_id: &[u8; 16]) -> DerivedKey {
    derive_label(RECOVERY_KEY_LABEL, recovery_key, account_id)
}

/// Derives `factor_kek` for server-side second factors.
#[must_use]
pub fn factor_kek(server_master_key: &[u8], server_key_id: &[u8; 16]) -> DerivedKey {
    derive_label(SERVER_FACTORS_LABEL, server_master_key, server_key_id)
}

/// Stretches a password with Argon2id profile 1.
///
/// The caller supplies a random 128-bit salt and must persist it with the
/// account. Values below this profile are never accepted.
pub fn stretch_password(
    password: &[u8],
    salt: &[u8; ARGON2_SALT_LEN],
) -> Result<DerivedKey, PasswordError> {
    if password.is_empty() {
        return Err(PasswordError::EmptyPassword);
    }
    stretch_with(
        password,
        salt,
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
    )
}

fn stretch_with(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<DerivedKey, PasswordError> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(DERIVED_KEY_LEN))
        .map_err(|_| PasswordError::InvalidParameters)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; DERIVED_KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| PasswordError::InvalidParameters)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{AssociatedData, ParamsBuilder};

    fn hex(input: &str) -> Vec<u8> {
        let digits: Vec<u8> = input.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn hkdf_matches_rfc5869_test_case_1() {
        // RFC 5869 Appendix A.1.
        let ikm = vec![0x0b; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hkdf.expand(&info, &mut okm).unwrap();
        assert_eq!(
            okm.as_slice(),
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    #[test]
    fn every_label_is_distinct_and_domain_separated() {
        let ikm = [0x11; 32];
        let salt = [0x22; 32];
        let keys = [
            auth_credential(&ikm, &salt),
            account_kek(&ikm, &salt),
            recovery_credential(&ikm, &[0x22; 16]),
            recovery_kek(&ikm, &[0x22; 16]),
            factor_kek(&ikm, &[0x22; 16]),
        ];
        for (i, left) in keys.iter().enumerate() {
            for right in keys.iter().skip(i + 1) {
                assert_ne!(left, right);
            }
        }
        assert_eq!(auth_credential(&ikm, &salt), auth_credential(&ikm, &salt));
        assert_ne!(
            auth_credential(&ikm, &salt),
            auth_credential(&[0x12; 32], &salt)
        );
    }

    #[test]
    fn argon2id_is_deterministic_and_salt_bound() {
        // Structural checks use reduced memory so the test stays fast; the
        // production profile is exercised once below.
        let salt = [0x42; ARGON2_SALT_LEN];
        let first = stretch_with(b"correct horse battery staple", &salt, 32, 2, 1).unwrap();
        let second = stretch_with(b"correct horse battery staple", &salt, 32, 2, 1).unwrap();
        assert_eq!(first, second);
        let other = stretch_with(
            b"correct horse battery staple",
            &[0x43; ARGON2_SALT_LEN],
            32,
            2,
            1,
        )
        .unwrap();
        assert_ne!(first, other);
        assert_ne!(
            first,
            stretch_with(b"wrong horse battery staple", &salt, 32, 2, 1).unwrap()
        );
        assert_eq!(
            stretch_password(b"", &salt),
            Err(PasswordError::EmptyPassword)
        );

        let production = stretch_password(b"correct horse battery staple", &salt).unwrap();
        assert_ne!(production, [0u8; DERIVED_KEY_LEN]);
        assert_eq!(
            production,
            stretch_password(b"correct horse battery staple", &salt).unwrap()
        );
    }

    #[test]
    fn argon2id_matches_rfc9106_v0x13_vector() {
        // RFC 9106 §5.3 / reference implementation: m=32 KiB, t=3, p=4,
        // 32-byte password, 16-byte salt, 8-byte secret, 12-byte associated
        // data. Expected Argon2id v0x13 tag from the specification.
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(AssociatedData::new(&[0x04; 12]).unwrap())
            .build()
            .unwrap();
        let argon2 =
            Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params)
                .unwrap();
        let mut tag = [0u8; 32];
        argon2
            .hash_password_into(&[0x01; 32], &[0x02; 16], &mut tag)
            .unwrap();
        assert_eq!(
            tag,
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659").as_slice()
        );
    }
}
