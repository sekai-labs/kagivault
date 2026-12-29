//! Client-side KDF orchestration using `kagivault-crypto`.
//!
//! Turns a user's master password, per-account Argon2id salt, and 256-bit
//! Secret Key into the domain-separated `auth_credential` (for OPAQUE login)
//! and `account_kek` (for wrapping/unwrapping the Account Key).

use core::fmt;

use kagivault_crypto::kdf::{ARGON2_SALT_LEN, DERIVED_KEY_LEN};
use kagivault_crypto::{DerivedKey, PasswordError, account_kek, auth_credential, stretch_password};
use zeroize::Zeroize;

/// Input required to derive the client's authentication and account-wrapping keys.
///
/// Secret fields are zeroized on drop and redacted in `Debug`.
pub struct KdfInput {
    password: Vec<u8>,
    salt: [u8; ARGON2_SALT_LEN],
    secret_key: [u8; DERIVED_KEY_LEN],
}

impl KdfInput {
    /// Constructs a new `KdfInput`.
    #[must_use]
    pub fn new(
        password: Vec<u8>,
        salt: [u8; ARGON2_SALT_LEN],
        secret_key: [u8; DERIVED_KEY_LEN],
    ) -> Self {
        Self {
            password,
            salt,
            secret_key,
        }
    }

    /// Returns the 16-byte Argon2id salt for this input.
    #[must_use]
    pub const fn salt(&self) -> [u8; ARGON2_SALT_LEN] {
        self.salt
    }

    /// Stretches the password with Argon2id (profile 1) and derives
    /// `auth_credential` (`kagivault/auth/v1`) and `account_kek`
    /// (`kagivault/account/v1`).
    pub fn derive(&self) -> Result<DerivedCredentials, PasswordError> {
        let mut master_key = stretch_password(&self.password, &self.salt)?;
        let auth = auth_credential(&master_key, &self.secret_key);
        let kek = account_kek(&master_key, &self.secret_key);
        master_key.zeroize();
        Ok(DerivedCredentials {
            auth_credential: auth,
            account_kek: kek,
        })
    }
}

impl fmt::Debug for KdfInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KdfInput(<redacted>)")
    }
}

impl Drop for KdfInput {
    fn drop(&mut self) {
        self.password.zeroize();
        self.salt.zeroize();
        self.secret_key.zeroize();
    }
}

/// Domain-separated credentials derived from `KdfInput`.
///
/// Zeroized on drop and redacted in `Debug`.
pub struct DerivedCredentials {
    auth_credential: DerivedKey,
    account_kek: DerivedKey,
}

impl DerivedCredentials {
    /// Returns the credential input for OPAQUE registration/login.
    #[must_use]
    pub fn auth_credential(&self) -> &DerivedKey {
        &self.auth_credential
    }

    /// Returns the Account KEK used to wrap/unwrap the Account Key.
    #[must_use]
    pub fn account_kek(&self) -> &DerivedKey {
        &self.account_kek
    }
}

impl fmt::Debug for DerivedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedCredentials(<redacted>)")
    }
}

impl Drop for DerivedCredentials {
    fn drop(&mut self) {
        self.auth_credential.zeroize();
        self.account_kek.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_domain_separated_keys_matching_crypto_labels() {
        let password = b"correct horse battery staple".to_vec();
        let salt = [0x11; ARGON2_SALT_LEN];
        let secret_key = [0x22; DERIVED_KEY_LEN];

        let input = KdfInput::new(password.clone(), salt, secret_key);
        let creds = input.derive().unwrap();

        let expected_master = stretch_password(&password, &salt).unwrap();
        assert_eq!(
            creds.auth_credential(),
            &auth_credential(&expected_master, &secret_key)
        );
        assert_eq!(
            creds.account_kek(),
            &account_kek(&expected_master, &secret_key)
        );
        assert_ne!(creds.auth_credential(), creds.account_kek());
    }

    #[test]
    fn rejects_empty_password() {
        let input = KdfInput::new(Vec::new(), [0x11; ARGON2_SALT_LEN], [0x22; DERIVED_KEY_LEN]);
        assert_eq!(input.derive().unwrap_err(), PasswordError::EmptyPassword);
    }

    #[test]
    fn debug_never_exposes_secrets() {
        let input = KdfInput::new(
            b"super-secret-password".to_vec(),
            [0xAA; ARGON2_SALT_LEN],
            [0xBB; DERIVED_KEY_LEN],
        );
        let input_dbg = format!("{input:?}");
        assert_eq!(input_dbg, "KdfInput(<redacted>)");
        assert!(!input_dbg.contains("super-secret"));

        let creds = input.derive().unwrap();
        let creds_dbg = format!("{creds:?}");
        assert_eq!(creds_dbg, "DerivedCredentials(<redacted>)");
    }
}
