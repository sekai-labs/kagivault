//! Pure domain model for Kagivault.
//!
//! This crate contains aggregates, value objects, invariants, and typed
//! identifiers. It performs no I/O, reads no clock, holds no serialization or
//! database concerns, and depends on no cryptography. Time is always passed in
//! by the caller as a [`time::Timestamp`].
//!
//! Phase 2 establishes the shared kernel and the Identity context. Organization,
//! Access, Vault, Secrets, and Audit aggregates arrive with the phases that
//! implement them.

pub mod access;
pub mod audit;
pub mod certificate;
pub mod error;
pub mod identity;
pub mod ids;
pub mod organization;
pub mod outbox;
pub mod secrets;
pub mod time;
pub mod value;
pub mod vault;

pub use access::{
    CollectionAccessGrant, EnvironmentAccessGrant, OrgAction, OrganizationRole,
    is_org_action_allowed,
};
pub use audit::{AuditEvent, AuditOutcome};
pub use certificate::{Certificate, CertificateExpiry, CertificateSource};
pub use error::DomainError;
pub use identity::{
    Account, AccountPublicKeys, AccountStatus, CredentialRecord, Device, DeviceKind, DeviceName,
    DisplayName, DomainEvent, Email, EmergencyAccessGrant, EmergencyAccessState, Invitation,
    MachineIdentity, OpaqueRecord, RecoveryEnrollment, Session, SessionPolicy, SessionState,
    TokenScope, TokenState, TwoFactorEnrollment, TwoFactorMethod, TwoFactorPolicy,
};
pub use ids::{
    AccountId, AttachmentId, AuditEventId, CertificateId, CollectionId, CredentialId, DeviceId,
    EmergencyAccessId, EnvironmentId, GroupId, IdentityGrantId, InfraSecretId, InvitationId,
    ItemId, KeyGrantId, MachineIdentityId, MembershipId, OrgInvitationId, OrganizationId,
    OutboxJobId, PolicyId, ProjectId, RecoveryId, RekeyRequestId, RotationScheduleId,
    SecretVersionId, SessionId, TwoFactorId, VaultId,
};
pub use organization::{
    Group, GroupMember, Membership, MembershipStatus, OrgInvitation, OrgPolicy, Organization,
    OrganizationStatus, PolicyKind, RekeyEligibility, check_rekey_eligibility,
};
pub use outbox::{OutboxJob, OutboxJobState};
pub use secrets::{
    Environment, IdentityGrant, InfraSecret, Project, RotationSchedule, SecretVersion,
};
pub use time::{Seconds, Timestamp};
pub use value::SecretDigest;
pub use vault::{
    Attachment, Collection, ItemScope, ItemState, KeyGrant, PersonalVault, RekeyRequest,
    RekeyState, TravelModeState, VaultItem,
};
