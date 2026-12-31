//! Ports implemented by adapters and the composition root.
//!
//! Every trait is object-safe and `Send + Sync` so use cases can take
//! `&dyn` references. The unit of work owns one transaction; committing
//! publishes its writes, dropping it discards them.

use async_trait::async_trait;
use core::fmt;
use kagivault_domain::{
    Account, AccountId, AccountPublicKeys, Attachment, AttachmentId, AuditEvent, Certificate,
    CertificateId, Collection, CollectionAccessGrant, CollectionId, CredentialRecord, Device,
    DeviceId, DomainEvent, EmergencyAccessGrant, EmergencyAccessId, Environment,
    EnvironmentAccessGrant, EnvironmentId, Group, GroupId, GroupMember, IdentityGrant, InfraSecret,
    InfraSecretId, Invitation, InvitationId, ItemId, ItemScope, KeyGrant, KeyGrantId,
    MachineIdentity, MachineIdentityId, Membership, OrgInvitation, OrgInvitationId, OrgPolicy,
    Organization, OrganizationId, OutboxJob, OutboxJobId, PersonalVault, PolicyKind, Project,
    ProjectId, RecoveryEnrollment, RekeyRequest, RotationSchedule, Seconds, SecretDigest,
    SecretVersion, Session, SessionId, Timestamp, TravelModeState, TwoFactorEnrollment, VaultId,
    VaultItem,
};
use uuid::Uuid;

/// Wall clock supplied by the composition root.
pub trait Clock: Send + Sync {
    /// Current time.
    fn now(&self) -> Timestamp;
}

/// Platform CSPRNG.
pub trait Entropy: Send + Sync {
    /// Fills the buffer or fails closed.
    fn fill(&self, out: &mut [u8]) -> Result<(), EntropyError>;
}

/// Failure to obtain entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyError {
    /// The platform source is unavailable.
    Unavailable,
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entropy source unavailable")
    }
}

impl core::error::Error for EntropyError {}

/// Mints UUIDv7 identifiers from the clock and entropy.
pub trait IdGenerator: Send + Sync {
    /// Next identifier.
    fn next_uuid(&self) -> Uuid;
}

/// SHA-256 token and material digesting port.
pub trait TokenHasher: Send + Sync {
    /// Computes the SHA-256 digest of `input`.
    fn sha256(&self, input: &[u8]) -> SecretDigest;
}

/// Cryptographic port failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoPortError {
    /// Input encoding or protocol state was invalid.
    InvalidInput,
    /// Verification or decryption failed.
    Failed,
}

impl fmt::Display for CryptoPortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid cryptographic input"),
            Self::Failed => f.write_str("cryptographic operation failed"),
        }
    }
}

impl core::error::Error for CryptoPortError {}

/// Output of OPAQUE login start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpaqueLoginStart {
    /// KE2 response returned to the client.
    pub response: Vec<u8>,
    /// Server login state persisted until `login_finish`.
    pub state: Vec<u8>,
}

/// OPAQUE server operations implemented by `kagivault-crypto` in `server`.
pub trait OpaqueServerPort: Send + Sync {
    /// Starts OPAQUE registration.
    fn registration_start(
        &self,
        credential_identifier: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError>;

    /// Finishes OPAQUE registration and returns the password file to store.
    fn registration_finish(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoPortError>;

    /// Starts OPAQUE login. Passing `None` for `password_file` runs a dummy
    /// evaluation so unknown accounts cannot be distinguished by timing.
    fn login_start(
        &self,
        credential_identifier: &[u8],
        password_file: Option<&[u8]>,
        request: &[u8],
    ) -> Result<OpaqueLoginStart, CryptoPortError>;

    /// Finishes OPAQUE login and verifies the client proof.
    fn login_finish(&self, state: &[u8], finalization: &[u8]) -> Result<(), CryptoPortError>;
}

/// Deployment-key encryption for server-held second factors (never user keys).
pub trait FactorCipherPort: Send + Sync {
    /// Encrypts server-held factor material under deployment key `key_version`.
    fn encrypt_factor(
        &self,
        key_version: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError>;

    /// Decrypts server-held factor material.
    fn decrypt_factor(
        &self,
        key_version: u32,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoPortError>;
}

/// Mailer failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailerError {
    /// Delivery failed.
    DeliveryFailed,
}

impl fmt::Display for MailerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mail delivery failed")
    }
}

impl core::error::Error for MailerError {}

/// Outbound transactional email port. Payloads must never contain vault secrets.
#[async_trait]
pub trait MailerPort: Send + Sync {
    /// Sends an email-verification message carrying the one-time token.
    async fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError>;

    /// Sends an account invitation carrying the one-time invitation token.
    async fn send_invitation(&self, to: &str, token: &str) -> Result<(), MailerError>;

    /// Sends a security notification (login, 2FA change, recovery).
    async fn send_security_notice(&self, to: &str, event_summary: &str) -> Result<(), MailerError>;
}

/// Rate limiting port.
#[async_trait]
pub trait RateLimiterPort: Send + Sync {
    /// Checks and records an attempt for `key`. Returns `true` if allowed,
    /// `false` if the limit within `window` is exceeded.
    async fn check_and_record(
        &self,
        key: &str,
        limit: u32,
        window: Seconds,
        now: Timestamp,
    ) -> Result<bool, StoreError>;
}

/// Persistence failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The store is temporarily unavailable.
    Unavailable,
    /// A uniqueness or optimistic-concurrency constraint rejected the write.
    Conflict,
    /// Stored data violates a domain or schema invariant.
    Corrupt,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("store unavailable"),
            Self::Conflict => f.write_str("store conflict"),
            Self::Corrupt => f.write_str("store contains corrupt data"),
        }
    }
}

impl core::error::Error for StoreError {}

/// One Identity transaction.
#[async_trait]
pub trait IdentityUnitOfWork: Send {
    /// Loads an account.
    async fn get_account(&mut self, id: AccountId) -> Result<Option<Account>, StoreError>;

    /// Finds an account by its exact email string.
    async fn find_account_by_email(&mut self, email: &str) -> Result<Option<Account>, StoreError>;

    /// Inserts or updates an account.
    async fn put_account(&mut self, account: &Account) -> Result<(), StoreError>;

    /// Loads a session.
    async fn get_session(&mut self, id: SessionId) -> Result<Option<Session>, StoreError>;

    /// Finds a session by its SHA-256 token digest.
    async fn find_session_by_token_digest(
        &mut self,
        _digest: SecretDigest,
    ) -> Result<Option<Session>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Lists all sessions for an account.
    async fn list_sessions_by_account(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Vec<Session>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates a session.
    async fn put_session(&mut self, session: &Session) -> Result<(), StoreError>;

    /// Loads a device.
    async fn get_device(&mut self, id: DeviceId) -> Result<Option<Device>, StoreError>;

    /// Inserts or updates a device.
    async fn put_device(&mut self, device: &Device) -> Result<(), StoreError>;

    /// Deletes a device record.
    async fn delete_device(&mut self, _id: DeviceId) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Loads the primary credential record for an account.
    async fn get_credential_by_account(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates a credential record.
    async fn put_credential(&mut self, _credential: &CredentialRecord) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Loads the recovery enrollment for an account.
    async fn get_recovery_by_account(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Option<RecoveryEnrollment>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates a recovery enrollment.
    async fn put_recovery(&mut self, _recovery: &RecoveryEnrollment) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Lists second-factor enrollments for an account.
    async fn list_two_factors(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Vec<TwoFactorEnrollment>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates a second-factor enrollment.
    async fn put_two_factor(&mut self, _factor: &TwoFactorEnrollment) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Finds an invitation by its SHA-256 token digest.
    async fn find_invitation_by_digest(
        &mut self,
        _digest: SecretDigest,
    ) -> Result<Option<Invitation>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Loads an invitation by ID.
    async fn get_invitation(
        &mut self,
        _id: InvitationId,
    ) -> Result<Option<Invitation>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates an invitation.
    async fn put_invitation(&mut self, _invitation: &Invitation) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Loads an emergency access grant.
    async fn get_emergency_access(
        &mut self,
        _id: EmergencyAccessId,
    ) -> Result<Option<EmergencyAccessGrant>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates an emergency access grant.
    async fn put_emergency_access(
        &mut self,
        _grant: &EmergencyAccessGrant,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Loads a machine identity.
    async fn get_machine_identity(
        &mut self,
        _id: MachineIdentityId,
    ) -> Result<Option<MachineIdentity>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Finds a machine identity by its token digest.
    async fn find_machine_by_token_digest(
        &mut self,
        _digest: SecretDigest,
    ) -> Result<Option<MachineIdentity>, StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Inserts or updates a machine identity.
    async fn put_machine_identity(&mut self, _machine: &MachineIdentity) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Lists machine identities owned by an organization.
    async fn list_machine_identities(
        &mut self,
        _organization_id: OrganizationId,
    ) -> Result<Vec<MachineIdentity>, StoreError> {
        Ok(Vec::new())
    }

    /// Loads the account's self-signed public key bundle.
    async fn get_account_keys(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Option<AccountPublicKeys>, StoreError> {
        Ok(None)
    }

    /// Inserts or updates the account's public key bundle.
    async fn put_account_keys(&mut self, _keys: &AccountPublicKeys) -> Result<(), StoreError> {
        Ok(())
    }

    /// Records a domain event in the same unit of work.
    async fn record_event(&mut self, _event: &DomainEvent) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }

    /// Commits the transaction.
    async fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// Opens Identity transactions.
#[async_trait]
pub trait IdentityUnitOfWorkFactory: Send + Sync {
    /// Begins a transaction.
    async fn begin(&self) -> Result<Box<dyn IdentityUnitOfWork>, StoreError>;
}

/// Vault hook consulted during offboarding to check whether collection rekey
/// can complete. Implemented by Vault in Phase 5.
#[async_trait]
pub trait CollectionRekeyHook: Send + Sync {
    /// Returns the number of remaining active members who hold a key grant
    /// for collections affected by removing `account_id` from `organization_id`.
    async fn remaining_grant_holders(
        &self,
        organization_id: OrganizationId,
        removed_account_id: AccountId,
    ) -> Result<usize, StoreError>;

    /// Revokes collection/environment permissions and key grants for an
    /// offboarded member. Best-effort hook implemented by the composition root.
    async fn revoke_member_access(
        &self,
        _organization_id: OrganizationId,
        _removed_account_id: AccountId,
        _now: Timestamp,
    ) -> Result<(), StoreError> {
        Ok(())
    }
}

/// One Organization + Access + Audit + Outbox transaction.
#[async_trait]
pub trait OrganizationUnitOfWork: Send {
    /// Loads an organization.
    async fn get_organization(
        &mut self,
        id: OrganizationId,
    ) -> Result<Option<Organization>, StoreError>;

    /// Inserts or updates an organization.
    async fn put_organization(&mut self, org: &Organization) -> Result<(), StoreError>;

    /// Loads a membership by `(organization_id, account_id)`.
    async fn get_membership(
        &mut self,
        org_id: OrganizationId,
        account_id: AccountId,
    ) -> Result<Option<Membership>, StoreError>;

    /// Lists memberships for an organization.
    async fn list_memberships(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Membership>, StoreError>;

    /// Inserts or updates a membership.
    async fn put_membership(&mut self, membership: &Membership) -> Result<(), StoreError>;

    /// Lists organizations the account is an active member of.
    async fn list_organizations_for_account(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Vec<Organization>, StoreError> {
        Ok(Vec::new())
    }

    /// Lists invitations for an organization.
    async fn list_org_invitations(
        &mut self,
        _org_id: OrganizationId,
    ) -> Result<Vec<OrgInvitation>, StoreError> {
        Ok(Vec::new())
    }

    /// Lists groups for an organization.
    async fn list_groups(&mut self, _org_id: OrganizationId) -> Result<Vec<Group>, StoreError> {
        Ok(Vec::new())
    }

    /// Lists policies for an organization.
    async fn list_policies(
        &mut self,
        _org_id: OrganizationId,
    ) -> Result<Vec<OrgPolicy>, StoreError> {
        Ok(Vec::new())
    }

    /// Loads a group.
    async fn get_group(&mut self, id: GroupId) -> Result<Option<Group>, StoreError>;

    /// Inserts or updates a group.
    async fn put_group(&mut self, group: &Group) -> Result<(), StoreError>;

    /// Adds a member to a group.
    async fn add_group_member(&mut self, member: &GroupMember) -> Result<(), StoreError>;

    /// Removes a member from a group.
    async fn remove_group_member(
        &mut self,
        group_id: GroupId,
        account_id: AccountId,
    ) -> Result<(), StoreError>;

    /// Lists members of a group.
    async fn list_group_members(
        &mut self,
        group_id: GroupId,
    ) -> Result<Vec<GroupMember>, StoreError>;

    /// Finds an organization invitation by SHA-256 token digest.
    async fn find_org_invitation_by_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<OrgInvitation>, StoreError>;

    /// Loads an organization invitation by ID.
    async fn get_org_invitation(
        &mut self,
        id: OrgInvitationId,
    ) -> Result<Option<OrgInvitation>, StoreError>;

    /// Inserts or updates an organization invitation.
    async fn put_org_invitation(&mut self, inv: &OrgInvitation) -> Result<(), StoreError>;

    /// Revokes all pending invitations for `(organization_id, email)`.
    async fn revoke_pending_org_invitations(
        &mut self,
        org_id: OrganizationId,
        email: &str,
        now: Timestamp,
    ) -> Result<(), StoreError>;

    /// Loads an organization policy.
    async fn get_policy(
        &mut self,
        org_id: OrganizationId,
        kind: PolicyKind,
    ) -> Result<Option<OrgPolicy>, StoreError>;

    /// Inserts or updates an organization policy.
    async fn put_policy(&mut self, policy: &OrgPolicy) -> Result<(), StoreError>;

    /// Appends an audit event (append-only, committed in the same UoW).
    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError>;

    /// Lists audit events for an organization.
    async fn list_audit(
        &mut self,
        org_id: OrganizationId,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError>;

    /// Enqueues an outbox job (committed in the same UoW).
    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError>;

    /// Leases the next available outbox job.
    async fn lease_next_outbox(
        &mut self,
        owner: &str,
        lease_duration: Seconds,
        now: Timestamp,
    ) -> Result<Option<OutboxJob>, StoreError>;

    /// Updates an outbox job after completion or failure.
    async fn put_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError>;

    /// Lists dead-lettered outbox jobs.
    async fn list_dead_letter_outbox(&mut self) -> Result<Vec<OutboxJob>, StoreError>;

    /// Looks up a job by ID.
    async fn get_outbox(&mut self, id: OutboxJobId) -> Result<Option<OutboxJob>, StoreError>;

    /// Commits the transaction.
    async fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// Opens Organization/Access/Audit/Outbox transactions.
#[async_trait]
pub trait OrganizationUnitOfWorkFactory: Send + Sync {
    /// Begins a transaction.
    async fn begin(&self) -> Result<Box<dyn OrganizationUnitOfWork>, StoreError>;
}

/// Verifies signed key grants without ever holding private keys.
pub trait GrantVerifierPort: Send + Sync {
    /// Verifies `signature` over `KGSIG1 || Purpose::KeyGrant || signer_id || payload`.
    fn verify_key_grant(
        &self,
        signer_public_key: &[u8; 32],
        signer_id: &[u8; 16],
        payload: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), CryptoPortError>;
}

/// Verifies a self-signed account public key bundle at registration.
pub trait KeyBundleVerifierPort: Send + Sync {
    /// Verifies `signature` over `agreement_public_key || signing_public_key`.
    fn verify_key_bundle(
        &self,
        agreement_public_key: &[u8; 32],
        signing_public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), CryptoPortError>;
}

/// Validates `KGV1` envelope framing and size limits without decrypting.
pub trait EnvelopeValidatorPort: Send + Sync {
    /// Checks that `envelope` has a valid `KGV1` header and does not exceed `max_bytes`.
    fn validate_envelope(&self, envelope: &[u8], max_bytes: usize) -> Result<(), CryptoPortError>;
}

/// Opaque encrypted blob storage (local filesystem in Phases 5-6; S3 deferred).
#[async_trait]
pub trait BlobStorePort: Send + Sync {
    /// Appends or writes chunk `sequence` for `blob_key`.
    async fn put_chunk(&self, blob_key: &str, sequence: u64, data: &[u8])
    -> Result<(), StoreError>;

    /// Reads the stored blob bytes for `blob_key`.
    async fn get_blob(&self, blob_key: &str) -> Result<Vec<u8>, StoreError>;

    /// Deletes `blob_key` if present.
    async fn delete_blob(&self, blob_key: &str) -> Result<(), StoreError>;
}

/// One Vault transaction (vaults, collections, items, attachments, grants,
/// rekey, travel mode, plus atomic audit/outbox writes).
#[async_trait]
pub trait VaultUnitOfWork: Send {
    async fn get_personal_vault(
        &mut self,
        id: VaultId,
    ) -> Result<Option<PersonalVault>, StoreError>;
    async fn get_personal_vault_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<PersonalVault>, StoreError>;
    async fn put_personal_vault(&mut self, vault: &PersonalVault) -> Result<(), StoreError>;

    async fn get_collection(&mut self, id: CollectionId) -> Result<Option<Collection>, StoreError>;
    async fn list_collections_by_org(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Collection>, StoreError>;
    async fn put_collection(&mut self, collection: &Collection) -> Result<(), StoreError>;

    async fn get_key_grant(&mut self, id: KeyGrantId) -> Result<Option<KeyGrant>, StoreError>;
    async fn list_grants_for_collection(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Vec<KeyGrant>, StoreError>;
    async fn list_grants_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<KeyGrant>, StoreError>;
    async fn put_key_grant(&mut self, grant: &KeyGrant) -> Result<(), StoreError>;

    async fn get_collection_access(
        &mut self,
        _collection_id: CollectionId,
        _account_id: AccountId,
    ) -> Result<Option<CollectionAccessGrant>, StoreError> {
        Ok(None)
    }
    async fn put_collection_access(
        &mut self,
        _grant: &CollectionAccessGrant,
    ) -> Result<(), StoreError> {
        Ok(())
    }
    async fn list_collection_access_for_account(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        Ok(Vec::new())
    }
    async fn list_collection_access_for_collection(
        &mut self,
        _collection_id: CollectionId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        Ok(Vec::new())
    }

    async fn get_active_rekey(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Option<RekeyRequest>, StoreError>;
    async fn put_rekey_request(&mut self, req: &RekeyRequest) -> Result<(), StoreError>;

    async fn get_item(&mut self, id: ItemId) -> Result<Option<VaultItem>, StoreError>;
    async fn list_items_for_scope(
        &mut self,
        scope: ItemScope,
    ) -> Result<Vec<VaultItem>, StoreError>;
    async fn put_item(&mut self, item: &VaultItem) -> Result<(), StoreError>;

    async fn get_attachment(&mut self, id: AttachmentId) -> Result<Option<Attachment>, StoreError>;
    async fn put_attachment(&mut self, attachment: &Attachment) -> Result<(), StoreError>;

    async fn get_travel_mode(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<TravelModeState>, StoreError>;
    async fn put_travel_mode(&mut self, state: &TravelModeState) -> Result<(), StoreError>;

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError>;
    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError>;

    async fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// Opens Vault transactions.
#[async_trait]
pub trait VaultUnitOfWorkFactory: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn VaultUnitOfWork>, StoreError>;
}

/// One Infrastructure Secrets transaction.
#[async_trait]
pub trait SecretsUnitOfWork: Send {
    async fn get_project(&mut self, id: ProjectId) -> Result<Option<Project>, StoreError>;
    async fn put_project(&mut self, project: &Project) -> Result<(), StoreError>;

    async fn get_environment(
        &mut self,
        id: EnvironmentId,
    ) -> Result<Option<Environment>, StoreError>;
    async fn put_environment(&mut self, env: &Environment) -> Result<(), StoreError>;

    async fn get_secret(&mut self, id: InfraSecretId) -> Result<Option<InfraSecret>, StoreError>;
    async fn find_secret_by_name(
        &mut self,
        environment_id: EnvironmentId,
        name: &str,
    ) -> Result<Option<InfraSecret>, StoreError>;
    async fn list_secrets(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<InfraSecret>, StoreError>;
    async fn put_secret(&mut self, secret: &InfraSecret) -> Result<(), StoreError>;

    async fn get_secret_version(
        &mut self,
        secret_id: InfraSecretId,
        version: u32,
    ) -> Result<Option<SecretVersion>, StoreError>;
    async fn put_secret_version(&mut self, version: &SecretVersion) -> Result<(), StoreError>;

    async fn get_identity_grant(
        &mut self,
        machine_identity_id: MachineIdentityId,
        environment_id: EnvironmentId,
    ) -> Result<Option<IdentityGrant>, StoreError>;
    async fn put_identity_grant(&mut self, grant: &IdentityGrant) -> Result<(), StoreError>;
    async fn list_identity_grants_for_environment(
        &mut self,
        _environment_id: EnvironmentId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        Ok(Vec::new())
    }
    async fn list_identity_grants_for_machine(
        &mut self,
        _machine_identity_id: MachineIdentityId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        Ok(Vec::new())
    }

    async fn list_projects_by_org(
        &mut self,
        _org_id: OrganizationId,
    ) -> Result<Vec<Project>, StoreError> {
        Ok(Vec::new())
    }
    async fn list_environments_by_project(
        &mut self,
        _project_id: ProjectId,
    ) -> Result<Vec<Environment>, StoreError> {
        Ok(Vec::new())
    }
    async fn list_secret_versions(
        &mut self,
        _secret_id: InfraSecretId,
    ) -> Result<Vec<SecretVersion>, StoreError> {
        Ok(Vec::new())
    }

    async fn get_environment_access(
        &mut self,
        _environment_id: EnvironmentId,
        _account_id: AccountId,
    ) -> Result<Option<EnvironmentAccessGrant>, StoreError> {
        Ok(None)
    }
    async fn put_environment_access(
        &mut self,
        _grant: &EnvironmentAccessGrant,
    ) -> Result<(), StoreError> {
        Ok(())
    }
    async fn list_environment_access_for_account(
        &mut self,
        _account_id: AccountId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        Ok(Vec::new())
    }
    async fn list_environment_access_for_environment(
        &mut self,
        _environment_id: EnvironmentId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        Ok(Vec::new())
    }

    async fn put_rotation_schedule(
        &mut self,
        schedule: &RotationSchedule,
    ) -> Result<(), StoreError>;
    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError>;
    async fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// Opens Infrastructure Secrets transactions.
#[async_trait]
pub trait SecretsUnitOfWorkFactory: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn SecretsUnitOfWork>, StoreError>;
}

/// One certificate inventory transaction (public certificate metadata only).
#[async_trait]
pub trait CertificateUnitOfWork: Send {
    async fn get_certificate(
        &mut self,
        id: CertificateId,
    ) -> Result<Option<Certificate>, StoreError>;
    async fn put_certificate(&mut self, cert: &Certificate) -> Result<(), StoreError>;
    async fn delete_certificate(&mut self, id: CertificateId) -> Result<bool, StoreError>;
    async fn list_certificates(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Certificate>, StoreError>;
    /// Appends an audit event in the same unit of work.
    async fn append_audit(&mut self, _event: &AuditEvent) -> Result<(), StoreError> {
        Ok(())
    }
    async fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// Opens certificate inventory transactions.
#[async_trait]
pub trait CertificateUnitOfWorkFactory: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn CertificateUnitOfWork>, StoreError>;
}

// --- Deferred integration ports (no adapters in v1; interfaces only) ---

/// Worker that proposes and applies external secret rotations.
#[async_trait]
pub trait SecretRotationWorkerPort: Send + Sync {
    /// Processes pending rotation requests chosen by the operator policy.
    async fn process_pending(&self) -> Result<usize, StoreError>;
}

/// Signer for internal CA, SSH CA, or KMS-backed keys. Holds key material
/// outside the server; the server only requests signatures over approved data.
#[async_trait]
pub trait SignerPort: Send + Sync {
    /// Signs `payload` after the signer independently validates the request.
    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, CryptoPortError>;
}

/// Dynamic secret broker (short-lived database/cloud credentials).
#[async_trait]
pub trait DynamicSecretBrokerPort: Send + Sync {
    /// Issues a short-lived credential for a lease.
    async fn issue_lease(&self, scope: &str, ttl: Seconds) -> Result<Vec<u8>, StoreError>;
}

/// Internal certificate authority port (deferred; no server-side key storage).
#[async_trait]
pub trait InternalCaPort: Send + Sync {
    /// Signs a certificate request after identity validation.
    async fn sign_request(&self, request: &[u8]) -> Result<Vec<u8>, CryptoPortError>;
}

/// External KMS port (deferred; server never obtains plaintext key material).
#[async_trait]
pub trait KmsPort: Send + Sync {
    /// Wraps key material using an external KMS key reference.
    async fn wrap(&self, key_ref: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoPortError>;
    /// Unwraps key material using an external KMS key reference.
    async fn unwrap(&self, key_ref: &str, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoPortError>;
}
