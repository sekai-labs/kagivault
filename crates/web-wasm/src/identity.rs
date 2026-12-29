//! Identity page state and OPAQUE/KDF entry points in WASM.

use kagivault_client::{ClientAuthError, KdfInput, PendingLogin, PendingRegistration};
use kagivault_crypto::kdf::{ARGON2_SALT_LEN, DERIVED_KEY_LEN};
use kagivault_protocol::PROTOCOL_VERSION;
use kagivault_protocol::auth::{LoginStartRequest, RegistrationStartRequest};
use rand::CryptoRng;

/// Active identity page view in the Web Vault WASM shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityPage {
    /// Sign-in page (`/app/login`).
    Login,
    /// Invitation-based registration page.
    Register,
    /// Two-factor verification step.
    TwoFactorChallenge,
}

/// WASM application controller keeping credentials and vault keys in WASM memory.
#[derive(Debug)]
pub struct IdentityApp {
    page: IdentityPage,
    protocol_version: u16,
}

impl Default for IdentityApp {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityApp {
    /// Initializes the identity WASM view on the login page.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            page: IdentityPage::Login,
            protocol_version: PROTOCOL_VERSION,
        }
    }

    /// Current page.
    #[must_use]
    pub const fn page(&self) -> IdentityPage {
        self.page
    }

    /// Protocol version targeted by this WASM build.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// Switches the active identity view.
    pub fn navigate(&mut self, page: IdentityPage) {
        self.page = page;
    }

    /// Starts OPAQUE registration from user-entered credentials without
    /// leaving plaintext password or Secret Key in JS/DOM.
    pub fn start_registration(
        &self,
        rng: &mut impl CryptoRng,
        password: Vec<u8>,
        salt: [u8; ARGON2_SALT_LEN],
        secret_key: [u8; DERIVED_KEY_LEN],
        invitation_token: String,
    ) -> Result<(PendingRegistration, RegistrationStartRequest), ClientAuthError> {
        let input = KdfInput::new(password, salt, secret_key);
        PendingRegistration::start(rng, &input, invitation_token)
    }

    /// Starts OPAQUE login from user-entered credentials without leaving
    /// plaintext password or Secret Key in JS/DOM.
    pub fn start_login(
        &self,
        rng: &mut impl CryptoRng,
        email: String,
        password: Vec<u8>,
        salt: [u8; ARGON2_SALT_LEN],
        secret_key: [u8; DERIVED_KEY_LEN],
    ) -> Result<(PendingLogin, LoginStartRequest), ClientAuthError> {
        let input = KdfInput::new(password, salt, secret_key);
        PendingLogin::start(rng, email, &input)
    }
}
