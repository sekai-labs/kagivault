//! Device aggregate and device naming.

use crate::error::DomainError;
use crate::ids::{AccountId, DeviceId};
use crate::time::Timestamp;

const MAX_DEVICE_NAME_BYTES: usize = 64;

/// A trimmed device name of 1 to 64 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeviceName(String);

impl DeviceName {
    /// Trims and validates the name.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_DEVICE_NAME_BYTES {
            return Err(DomainError::InvalidDeviceName {
                max_bytes: MAX_DEVICE_NAME_BYTES,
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

/// Client kind registered for a device. Metadata only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    /// Browser-delivered web vault.
    Web,
    /// Browser extension.
    Extension,
    /// Command-line client.
    Cli,
    /// Native mobile client.
    Mobile,
    /// Anything else.
    Other,
}

/// A registered device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    id: DeviceId,
    account_id: AccountId,
    name: DeviceName,
    kind: DeviceKind,
    first_seen_at: Timestamp,
    last_seen_at: Timestamp,
    revoked_at: Option<Timestamp>,
    client_version: Option<String>,
}

impl Device {
    /// Registers a device.
    #[must_use]
    pub fn register(
        id: DeviceId,
        account_id: AccountId,
        name: DeviceName,
        kind: DeviceKind,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            account_id,
            name,
            kind,
            first_seen_at: now,
            last_seen_at: now,
            revoked_at: None,
            client_version: None,
        }
    }

    /// Rebuilds a device from stored fields and validates observation ordering.
    #[allow(
        clippy::too_many_arguments,
        reason = "rehydration mirrors the seven stored device fields"
    )]
    pub fn restore(
        id: DeviceId,
        account_id: AccountId,
        name: DeviceName,
        kind: DeviceKind,
        first_seen_at: Timestamp,
        last_seen_at: Timestamp,
        revoked_at: Option<Timestamp>,
    ) -> Result<Self, DomainError> {
        if first_seen_at > last_seen_at {
            return Err(DomainError::InvalidPersistedState { entity: "device" });
        }
        Ok(Self {
            id,
            account_id,
            name,
            kind,
            first_seen_at,
            last_seen_at,
            revoked_at,
            client_version: None,
        })
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> DeviceId {
        self.id
    }

    /// Owning account.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Optional client version metadata (non-secret, no push fields).
    #[must_use]
    pub fn client_version(&self) -> Option<&str> {
        self.client_version.as_deref()
    }

    /// Attaches bounded, trimmed client version metadata.
    pub fn set_client_version(&mut self, version: &str) {
        let trimmed = version.trim();
        if trimmed.is_empty() {
            self.client_version = None;
        } else {
            let bounded: String = trimmed.chars().take(32).collect();
            self.client_version = Some(bounded);
        }
    }

    /// Name.
    #[must_use]
    pub fn name(&self) -> &DeviceName {
        &self.name
    }

    /// Client kind.
    #[must_use]
    pub const fn kind(&self) -> DeviceKind {
        self.kind
    }

    /// First registration time.
    #[must_use]
    pub const fn first_seen_at(&self) -> Timestamp {
        self.first_seen_at
    }

    /// Last activity time.
    #[must_use]
    pub const fn last_seen_at(&self) -> Timestamp {
        self.last_seen_at
    }

    /// Revocation time, if revoked.
    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    /// Whether the device is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Records activity.
    pub fn touch(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.is_revoked() {
            return Err(DomainError::InvalidTransition {
                entity: "device",
                from: "revoked",
                action: "touch",
            });
        }
        self.last_seen_at = now;
        Ok(())
    }

    /// Revokes the device. Repeated revocation is a no-op.
    pub fn revoke(&mut self, now: Timestamp) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Device, DeviceKind, DeviceName};
    use crate::error::DomainError;
    use crate::ids::{AccountId, DeviceId};
    use crate::time::Timestamp;
    use uuid::Uuid;

    fn device() -> Device {
        Device::register(
            DeviceId::from_uuid(Uuid::nil()),
            AccountId::from_uuid(Uuid::nil()),
            DeviceName::parse("  Laptop  ").unwrap(),
            DeviceKind::Cli,
            Timestamp::from_secs(1),
        )
    }

    #[test]
    fn name_is_trimmed_and_bounded() {
        assert_eq!(DeviceName::parse(" Laptop ").unwrap().as_str(), "Laptop");
        assert!(DeviceName::parse("  ").is_err());
        assert!(DeviceName::parse(&"x".repeat(65)).is_err());
    }

    #[test]
    fn restore_round_trips_and_rejects_reversed_observation() {
        let device = device();
        let restored = Device::restore(
            device.id(),
            device.account_id(),
            device.name().clone(),
            device.kind(),
            device.first_seen_at(),
            device.last_seen_at(),
            device.revoked_at(),
        )
        .unwrap();
        assert_eq!(restored, device);

        assert_eq!(
            Device::restore(
                device.id(),
                device.account_id(),
                device.name().clone(),
                device.kind(),
                device.last_seen_at(),
                Timestamp::from_secs(0),
                None,
            ),
            Err(DomainError::InvalidPersistedState { entity: "device" })
        );
    }

    #[test]
    fn touch_advances_last_seen_until_revoked() {
        let mut device = device();
        device.touch(Timestamp::from_secs(5)).unwrap();
        assert_eq!(device.last_seen_at(), Timestamp::from_secs(5));
        device.revoke(Timestamp::from_secs(6));
        assert!(device.is_revoked());
        assert_eq!(device.revoked_at(), Some(Timestamp::from_secs(6)));
        assert_eq!(
            device.touch(Timestamp::from_secs(7)),
            Err(DomainError::InvalidTransition {
                entity: "device",
                from: "revoked",
                action: "touch"
            })
        );
        device.revoke(Timestamp::from_secs(8));
        assert_eq!(device.revoked_at(), Some(Timestamp::from_secs(6)));
    }
}
