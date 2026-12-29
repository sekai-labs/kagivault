//! Account aggregate and identity value objects.

use crate::error::DomainError;
use crate::ids::AccountId;
use crate::time::Timestamp;

const MAX_EMAIL_BYTES: usize = 254;
const MAX_LOCAL_BYTES: usize = 64;
const MAX_DISPLAY_NAME_BYTES: usize = 100;

/// A conservatively validated email address.
///
/// Validation is intentionally narrower than RFC 5322: ASCII only, one `@`,
/// a non-empty local part without leading, trailing, or consecutive dots, and a
/// dot-separated domain with alphanumeric, hyphenated labels. The original
/// spelling is preserved; the type performs no case normalization.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Email(String);

impl Email {
    /// Parses and validates an address.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let bytes = input.as_bytes();
        if bytes.len() < 3 || bytes.len() > MAX_EMAIL_BYTES || !bytes.is_ascii() {
            return Err(DomainError::InvalidEmail);
        }
        if bytes
            .iter()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(DomainError::InvalidEmail);
        }
        let (local, domain) = input.split_once('@').ok_or(DomainError::InvalidEmail)?;
        if domain.contains('@') {
            return Err(DomainError::InvalidEmail);
        }
        if local.is_empty()
            || local.len() > MAX_LOCAL_BYTES
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
        {
            return Err(DomainError::InvalidEmail);
        }
        if !local
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'@')
        {
            return Err(DomainError::InvalidEmail);
        }
        if domain.is_empty()
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err(DomainError::InvalidEmail);
        }
        for label in domain.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DomainError::InvalidEmail);
            }
            if label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(DomainError::InvalidEmail);
            }
        }
        Ok(Self(input.to_owned()))
    }

    /// Returns the address as entered.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A trimmed, bounded human-readable name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DisplayName(String);

impl DisplayName {
    /// Trims surrounding whitespace and enforces 1 to 100 bytes.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(DomainError::InvalidDisplayName {
                max_bytes: MAX_DISPLAY_NAME_BYTES,
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the trimmed name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lifecycle of a human account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountStatus {
    /// Registration finished; email ownership is not yet verified.
    PendingVerification,
    /// Account is usable.
    Active,
    /// Account is disabled by the operator or by policy.
    Disabled,
    /// Account is deleted; terminal.
    Deleted,
}

impl AccountStatus {
    /// Stable name used in transition errors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingVerification => "pending verification",
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Deleted => "deleted",
        }
    }
}

/// A human account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    id: AccountId,
    email: Email,
    pending_email: Option<Email>,
    email_verified_at: Option<Timestamp>,
    display_name: DisplayName,
    status: AccountStatus,
    created_at: Timestamp,
    deletion_requested_at: Option<Timestamp>,
    deleted_at: Option<Timestamp>,
}

impl Account {
    /// Registers an account in `PendingVerification`.
    #[must_use]
    pub fn register(
        id: AccountId,
        email: Email,
        display_name: DisplayName,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            email,
            pending_email: None,
            email_verified_at: None,
            display_name,
            status: AccountStatus::PendingVerification,
            created_at: now,
            deletion_requested_at: None,
            deleted_at: None,
        }
    }

    /// Rebuilds an account from stored fields and validates its invariants.
    ///
    /// Verified and disabled accounts require a verification time; pending
    /// accounts have neither a pending email nor a verification time; deleted
    /// accounts cannot retain a pending email.
    pub fn restore(
        id: AccountId,
        email: Email,
        pending_email: Option<Email>,
        email_verified_at: Option<Timestamp>,
        display_name: DisplayName,
        status: AccountStatus,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        let valid = match status {
            AccountStatus::PendingVerification => {
                email_verified_at.is_none() && pending_email.is_none()
            }
            AccountStatus::Active | AccountStatus::Disabled => email_verified_at.is_some(),
            AccountStatus::Deleted => pending_email.is_none(),
        };
        if !valid {
            return Err(DomainError::InvalidPersistedState { entity: "account" });
        }
        Ok(Self {
            id,
            email,
            pending_email,
            email_verified_at,
            display_name,
            status,
            created_at,
            deletion_requested_at: None,
            deleted_at: None,
        })
    }

    /// Rebuilds an account from stored fields including deletion timestamps.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the nine stored account fields"
    )]
    pub fn restore_full(
        id: AccountId,
        email: Email,
        pending_email: Option<Email>,
        email_verified_at: Option<Timestamp>,
        display_name: DisplayName,
        status: AccountStatus,
        created_at: Timestamp,
        deletion_requested_at: Option<Timestamp>,
        deleted_at: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        let mut account = Self::restore(
            id,
            email,
            pending_email,
            email_verified_at,
            display_name,
            status,
            created_at,
        )?;
        account.deletion_requested_at = deletion_requested_at;
        account.deleted_at = deleted_at;
        Ok(account)
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> AccountId {
        self.id
    }

    /// Current verified address.
    #[must_use]
    pub fn email(&self) -> &Email {
        &self.email
    }

    /// Address awaiting verification, if an email change is pending.
    #[must_use]
    pub fn pending_email(&self) -> Option<&Email> {
        self.pending_email.as_ref()
    }

    /// When email ownership was last confirmed.
    #[must_use]
    pub const fn email_verified_at(&self) -> Option<Timestamp> {
        self.email_verified_at
    }

    /// Display name.
    #[must_use]
    pub fn display_name(&self) -> &DisplayName {
        &self.display_name
    }

    /// Lifecycle status.
    #[must_use]
    pub const fn status(&self) -> AccountStatus {
        self.status
    }

    /// Registration time.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Time deletion was requested, if requested.
    #[must_use]
    pub const fn deletion_requested_at(&self) -> Option<Timestamp> {
        self.deletion_requested_at
    }

    /// Time deletion completed, if deleted.
    #[must_use]
    pub const fn deleted_at(&self) -> Option<Timestamp> {
        self.deleted_at
    }

    /// Confirms email ownership and activates a pending account.
    ///
    /// If an email change is pending, the pending address becomes current.
    pub fn verify_email(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.status == AccountStatus::Deleted {
            return Err(self.transition("verify email"));
        }
        let had_pending = self.pending_email.is_some();
        if !had_pending && self.email_verified_at.is_some() {
            return Err(self.transition("verify email"));
        }
        if let Some(pending) = self.pending_email.take() {
            self.email = pending;
        }
        self.email_verified_at = Some(now);
        if self.status == AccountStatus::PendingVerification {
            self.status = AccountStatus::Active;
        }
        Ok(())
    }

    /// Starts an email change; confirmation arrives through [`Self::verify_email`].
    pub fn request_email_change(&mut self, email: Email) -> Result<(), DomainError> {
        if self.status != AccountStatus::Active {
            return Err(self.transition("request email change"));
        }
        self.pending_email = Some(email);
        Ok(())
    }

    /// Updates the display name.
    pub fn rename(&mut self, display_name: DisplayName) -> Result<(), DomainError> {
        if self.status == AccountStatus::Deleted {
            return Err(self.transition("rename"));
        }
        self.display_name = display_name;
        Ok(())
    }

    /// Disables an active account.
    pub fn disable(&mut self) -> Result<(), DomainError> {
        if self.status != AccountStatus::Active {
            return Err(self.transition("disable"));
        }
        self.status = AccountStatus::Disabled;
        Ok(())
    }

    /// Re-enables a disabled account whose email is verified.
    pub fn enable(&mut self) -> Result<(), DomainError> {
        if self.status != AccountStatus::Disabled {
            return Err(self.transition("enable"));
        }
        if self.email_verified_at.is_none() {
            return Err(DomainError::EmailNotVerified);
        }
        self.status = AccountStatus::Active;
        Ok(())
    }

    /// Marks the account deleted. This is terminal.
    pub fn delete(&mut self) -> Result<(), DomainError> {
        if self.status == AccountStatus::Deleted {
            return Err(self.transition("delete"));
        }
        self.status = AccountStatus::Deleted;
        self.pending_email = None;
        Ok(())
    }

    /// Records a deletion request for an active or disabled account.
    pub fn request_deletion(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.status == AccountStatus::Deleted {
            return Err(self.transition("request deletion"));
        }
        if self.deletion_requested_at.is_none() {
            self.deletion_requested_at = Some(now);
        }
        Ok(())
    }

    /// Completes account deletion at `now`. Idempotent if already deleted.
    pub fn complete_deletion(&mut self, now: Timestamp) {
        self.status = AccountStatus::Deleted;
        self.pending_email = None;
        if self.deleted_at.is_none() {
            self.deleted_at = Some(now);
        }
    }

    fn transition(&self, action: &'static str) -> DomainError {
        DomainError::InvalidTransition {
            entity: "account",
            from: self.status.as_str(),
            action,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Account, AccountStatus, DisplayName, Email};
    use crate::ids::AccountId;
    use crate::time::Timestamp;
    use uuid::Uuid;

    fn email(value: &str) -> Email {
        Email::parse(value).unwrap()
    }

    fn name(value: &str) -> DisplayName {
        DisplayName::parse(value).unwrap()
    }

    fn account() -> Account {
        Account::register(
            AccountId::from_uuid(Uuid::nil()),
            email("owner@example.com"),
            name("Owner"),
            Timestamp::from_secs(1_000),
        )
    }

    #[test]
    fn email_accepts_ordinary_addresses() {
        for value in [
            "a@b.co",
            "first.last@example.com",
            "user+tag@sub.example.co.uk",
            "x_y-z@example.io",
        ] {
            assert_eq!(email(value).as_str(), value);
        }
    }

    #[test]
    fn email_rejects_bad_shapes() {
        for value in [
            "",
            "plain",
            "@example.com",
            "user@",
            "user@@example.com",
            "user@example",
            ".user@example.com",
            "user.@example.com",
            "us..er@example.com",
            "user@-example.com",
            "user@example-.com",
            "user@exa mple.com",
            "us er@example.com",
            "üser@example.com",
            "user@exam_ple.com",
        ] {
            assert!(Email::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn email_rejects_oversized_input() {
        let long = format!("{}@example.com", "a".repeat(64));
        assert!(Email::parse(&long).is_ok());
        let local_too_long = format!("{}@example.com", "a".repeat(65));
        assert!(Email::parse(&local_too_long).is_err());
    }

    #[test]
    fn display_name_is_trimmed_and_bounded() {
        assert_eq!(name("  Ada  ").as_str(), "Ada");
        assert!(DisplayName::parse("   ").is_err());
        assert!(DisplayName::parse(&"x".repeat(101)).is_err());
        assert!(DisplayName::parse(&"x".repeat(100)).is_ok());
    }

    #[test]
    fn registration_starts_pending_and_activation_requires_verification() {
        let mut account = account();
        assert_eq!(account.status(), AccountStatus::PendingVerification);
        assert!(account.verify_email(Timestamp::from_secs(1_010)).is_ok());
        assert_eq!(account.status(), AccountStatus::Active);
        assert_eq!(
            account.email_verified_at(),
            Some(Timestamp::from_secs(1_010))
        );
        assert!(account.verify_email(Timestamp::from_secs(1_020)).is_err());
    }

    #[test]
    fn disable_enable_and_delete_are_ordered() {
        let mut account = account();
        assert!(account.disable().is_err());
        account.verify_email(Timestamp::from_secs(2)).unwrap();
        account.disable().unwrap();
        assert_eq!(account.status(), AccountStatus::Disabled);
        account.enable().unwrap();
        assert_eq!(account.status(), AccountStatus::Active);
        account.delete().unwrap();
        assert_eq!(account.status(), AccountStatus::Deleted);
        assert!(account.enable().is_err());
        assert!(account.delete().is_err());
        assert!(account.rename(name("Still")).is_err());
    }

    #[test]
    fn email_change_requires_confirmation() {
        let mut account = account();
        account.verify_email(Timestamp::from_secs(2)).unwrap();
        let new_email = email("new@example.com");
        account.request_email_change(new_email.clone()).unwrap();
        assert_eq!(account.email().as_str(), "owner@example.com");
        assert_eq!(account.pending_email(), Some(&new_email));
        account.verify_email(Timestamp::from_secs(3)).unwrap();
        assert_eq!(account.email(), &new_email);
        assert_eq!(account.pending_email(), None);
        assert_eq!(account.email_verified_at(), Some(Timestamp::from_secs(3)));
    }

    #[test]
    fn pending_account_cannot_change_email() {
        let mut account = account();
        assert!(
            account
                .request_email_change(email("other@example.com"))
                .is_err()
        );
    }

    #[test]
    fn restore_round_trips_and_rejects_inconsistent_fields() {
        let mut account = account();
        account.verify_email(Timestamp::from_secs(5)).unwrap();
        let restored = Account::restore(
            account.id(),
            account.email().clone(),
            account.pending_email().cloned(),
            account.email_verified_at(),
            account.display_name().clone(),
            account.status(),
            account.created_at(),
        )
        .unwrap();
        assert_eq!(restored, account);

        assert!(
            Account::restore(
                account.id(),
                account.email().clone(),
                None,
                None,
                account.display_name().clone(),
                AccountStatus::Active,
                account.created_at(),
            )
            .is_err()
        );

        assert!(
            Account::restore(
                account.id(),
                account.email().clone(),
                Some(email("pending@example.com")),
                None,
                account.display_name().clone(),
                AccountStatus::Deleted,
                account.created_at(),
            )
            .is_err()
        );
    }
}
