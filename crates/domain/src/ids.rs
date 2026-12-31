//! Typed identifiers for domain entities.

use core::fmt;
use uuid::Uuid;

macro_rules! define_uuid_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Wraps a UUID, normally a UUIDv7 minted by the application.
            #[must_use]
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            /// Returns the wrapped UUID.
            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self(Uuid::nil())
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }
    };
}

define_uuid_id!(AccountId, "Identifier of a human account.");
define_uuid_id!(DeviceId, "Identifier of a device.");
define_uuid_id!(SessionId, "Identifier of a session.");
define_uuid_id!(MachineIdentityId, "Identifier of a machine identity.");
define_uuid_id!(OrganizationId, "Identifier of an organization.");
define_uuid_id!(CredentialId, "Identifier of a credential record.");
define_uuid_id!(RecoveryId, "Identifier of a recovery enrollment.");
define_uuid_id!(TwoFactorId, "Identifier of a second-factor enrollment.");
define_uuid_id!(InvitationId, "Identifier of an invitation.");
define_uuid_id!(
    EmergencyAccessId,
    "Identifier of an emergency access grant."
);
define_uuid_id!(MembershipId, "Identifier of an organization membership.");
define_uuid_id!(GroupId, "Identifier of an organization group.");
define_uuid_id!(OrgInvitationId, "Identifier of an organization invitation.");
define_uuid_id!(PolicyId, "Identifier of an organization policy.");
define_uuid_id!(AuditEventId, "Identifier of an append-only audit event.");
define_uuid_id!(OutboxJobId, "Identifier of a leased outbox job.");
define_uuid_id!(CollectionId, "Identifier of a vault collection.");
define_uuid_id!(VaultId, "Identifier of a personal vault.");
define_uuid_id!(ItemId, "Identifier of a vault item.");
define_uuid_id!(AttachmentId, "Identifier of an encrypted attachment.");
define_uuid_id!(KeyGrantId, "Identifier of a cryptographic key grant.");
define_uuid_id!(RekeyRequestId, "Identifier of a collection rekey request.");
define_uuid_id!(
    ProjectId,
    "Identifier of an infrastructure secrets project."
);
define_uuid_id!(EnvironmentId, "Identifier of a deployment environment.");
define_uuid_id!(InfraSecretId, "Identifier of an infrastructure secret.");
define_uuid_id!(
    SecretVersionId,
    "Identifier of an immutable secret version."
);
define_uuid_id!(
    IdentityGrantId,
    "Identifier of a machine-identity environment grant."
);
define_uuid_id!(
    RotationScheduleId,
    "Identifier of a secret rotation schedule."
);
define_uuid_id!(CertificateId, "Identifier of a stored certificate.");

#[cfg(test)]
mod tests {
    use super::AccountId;
    use uuid::Uuid;

    #[test]
    fn uuid_round_trip_and_default() {
        let uuid = Uuid::from_u128(0x0123_4567_89AB_CDEF_0123_4567_89AB_CDEF);
        let id = AccountId::from_uuid(uuid);
        assert_eq!(id.as_uuid(), uuid);
        assert_eq!(AccountId::from(uuid), id);
        assert_eq!(Uuid::from(id), uuid);
        assert_eq!(AccountId::default().as_uuid(), Uuid::nil());
    }

    #[test]
    fn debug_is_named() {
        let id = AccountId::from_uuid(Uuid::nil());
        assert_eq!(
            format!("{id:?}"),
            "AccountId(00000000-0000-0000-0000-000000000000)"
        );
    }
}
