//! OPAQUE handshake transport and registration metadata.
//!
//! The server sees account email, device metadata, the KDF profile version, and
//! the account salt. It never sees the master password, the Secret Key, the
//! recovery key, or a derived credential.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bytes::{OpaqueMessage, PublicKey, Salt, SecretString, Signature};

/// KDF profile version 1 (Argon2id, 64 MiB, 3 iterations, parallelism 1).
pub const KDF_PROFILE_V1: u8 = 1;

/// Starts OPAQUE registration with a single-use invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationStartRequest {
    /// Single-use invitation token.
    pub invitation_token: SecretString,
    /// OPAQUE registration request.
    pub credential_request: OpaqueMessage,
}

/// Server response to a registration start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationStartResponse {
    /// OPAQUE registration response.
    pub credential_response: OpaqueMessage,
}

/// Self-signed account public keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyBundle {
    /// X25519 key agreement public key.
    pub agreement_public_key: PublicKey,
    /// Ed25519 signing public key.
    pub signing_public_key: PublicKey,
    /// Signature by the signing key over the bundle.
    pub signature: Signature,
}

/// Completes OPAQUE registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationFinishRequest {
    /// OPAQUE registration record produced by the client.
    pub credential_record: OpaqueMessage,
    /// Account public keys, self-signed.
    pub key_bundle: KeyBundle,
    /// Per-account 16-byte Argon2id salt generated client-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_salt: Option<Salt>,
}

/// Server acknowledgement of completed registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationFinishResponse {
    /// New account identifier.
    pub account_id: Uuid,
}

/// Starts an OPAQUE login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginStartRequest {
    /// Account email, used only to select the OPAQUE record.
    pub email: String,
    /// OPAQUE credential request.
    pub credential_request: OpaqueMessage,
}

/// Versioned client KDF profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KdfProfile {
    /// Profile version; unknown versions are rejected, never negotiated.
    pub version: u8,
}

/// Server response to a login start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginStartResponse {
    /// OPAQUE credential response.
    pub credential_response: OpaqueMessage,
    /// Account salt for client-side Argon2id.
    pub account_salt: Salt,
    /// KDF profile the client must satisfy.
    pub kdf_profile: KdfProfile,
}

/// Client metadata registered with a login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceDescriptor {
    /// Human-readable device name.
    pub name: String,
    /// Client kind.
    pub kind: DeviceKind,
}

/// Client kind. Metadata only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

/// Completes OPAQUE login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginFinishRequest {
    /// OPAQUE credential finalization.
    pub credential_finalization: OpaqueMessage,
    /// Device being registered for this login.
    pub device: DeviceDescriptor,
}

/// Server response to a completed OPAQUE login.
///
/// Documented credential exception: native clients receive `bearerToken` over
/// TLS; browser clients receive an `HttpOnly; Secure; SameSite=Strict` session
/// cookie and a per-session `csrfToken`. No vault secret or key material is
/// ever present.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginFinishResponse {
    /// Session identifier.
    pub session_id: Uuid,
    /// Native client bearer token (omitted for browser cookie sessions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<SecretString>,
    /// Per-session CSRF token for browser state-changing requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<SecretString>,
    /// True if a second factor must be verified before the session is active.
    pub requires_two_factor: bool,
}

/// Response to a session refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionRefreshResponse {
    /// Refreshed session identifier.
    pub session_id: Uuid,
    /// Updated idle expiry (Unix seconds UTC).
    pub idle_expires_at: i64,
    /// Hard absolute expiry (Unix seconds UTC).
    pub absolute_expires_at: i64,
}

/// Request to revoke a specific session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionRevokeRequest {
    /// Session identifier to revoke.
    pub session_id: Uuid,
}

/// Current-session bootstrap response used by the web vault after reload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionInfoResponse {
    /// Session identifier.
    pub session_id: Uuid,
    /// Account email.
    pub email: String,
    /// Per-session CSRF token for browser state-changing requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<SecretString>,
}

/// Session summary for account security pages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionSummary {
    /// Session identifier.
    pub session_id: Uuid,
    /// Session state name.
    pub state: String,
    /// Creation time (Unix seconds UTC).
    pub created_at: i64,
    /// Last-seen time (Unix seconds UTC).
    pub last_seen_at: i64,
    /// Idle expiry (Unix seconds UTC).
    pub idle_expires_at: i64,
    /// Absolute expiry (Unix seconds UTC).
    pub absolute_expires_at: i64,
    /// Whether this is the caller's current session.
    pub current: bool,
}

/// List of sessions belonging to the authenticated account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionListResponse {
    /// Sessions ordered by issuance time.
    pub sessions: Vec<SessionSummary>,
    /// Opaque cursor for the next page.
    pub next_cursor: Option<String>,
}

/// Request carrying an email-verification token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmailVerificationRequest {
    /// Single-use verification token delivered by mail.
    pub token: SecretString,
}

/// Request to resend an account email-verification message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResendVerificationRequest {
    /// Email address of the pending account.
    pub email: String,
}

/// Result of starting a second-factor enrollment.
///
/// `secret` and `otpauthUri` are present for TOTP enrollment; `recoveryCodes`
/// is present for recovery-code enrollment. They are returned exactly once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorEnrollResponse {
    /// Enrolled method.
    pub method: TwoFactorMethodDto,
    /// Base32 TOTP secret, returned once for the authenticator app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretString>,
    /// `otpauth://` provisioning URI for TOTP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otpauth_uri: Option<String>,
    /// One-time recovery codes, returned once at enrollment.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recovery_codes: Vec<SecretString>,
}

/// Active second-factor methods for the authenticated account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorStatusResponse {
    /// Confirmed, non-removed methods.
    pub active_methods: Vec<TwoFactorMethodDto>,
}

/// Wire representation of a second-factor method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TwoFactorMethodDto {
    /// TOTP authenticator.
    Totp,
    /// Emailed one-time code.
    Email,
    /// WebAuthn credential or passkey.
    Webauthn,
    /// Single-use recovery code.
    RecoveryCode,
}

/// Starts second-factor enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorEnrollStartRequest {
    /// Method to enroll.
    pub method: TwoFactorMethodDto,
}

/// Confirms second-factor enrollment or verifies a second-factor challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorVerifyRequest {
    /// Session awaiting second-factor completion (or active session for enrollment).
    pub session_id: Uuid,
    /// Factor method.
    pub method: TwoFactorMethodDto,
    /// Verification code or WebAuthn assertion payload.
    pub proof: SecretString,
}

/// Starts OPAQUE recovery login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryStartRequest {
    /// Account email.
    pub email: String,
    /// OPAQUE recovery credential request.
    pub credential_request: OpaqueMessage,
}

/// Completes OPAQUE recovery login and sets a replacement login credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryFinishRequest {
    /// OPAQUE recovery credential finalization.
    pub credential_finalization: OpaqueMessage,
    /// New primary OPAQUE login credential record.
    pub new_credential_record: OpaqueMessage,
    /// Optional replacement OPAQUE recovery credential record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement_recovery_record: Option<OpaqueMessage>,
}

/// Creates a machine identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineIdentityCreateRequest {
    /// Owning organization.
    pub organization_id: Uuid,
    /// Human-readable machine identity name.
    pub name: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// X25519 public key used as an HPKE grant recipient.
    pub agreement_public_key: PublicKey,
    /// Ed25519 public key for machine-signed requests.
    pub signing_public_key: PublicKey,
}

/// Request to issue or rotate a machine-identity token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineTokenIssueRequest {
    /// Token lifetime in seconds (bounded by the server).
    pub ttl_seconds: u64,
}

/// Machine identity metadata (never includes token bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineIdentityDto {
    /// Machine identity identifier.
    pub id: Uuid,
    /// Owning organization.
    pub organization_id: Uuid,
    /// Human-readable name.
    pub name: String,
    /// Scopes.
    pub scopes: Vec<String>,
    /// Whether a token is currently present.
    pub has_token: bool,
    /// Token expiry when a token exists.
    pub token_expires_at: Option<i64>,
    /// Last token usage.
    pub last_used_at: Option<i64>,
    /// Revocation time.
    pub revoked_at: Option<i64>,
    /// Registered X25519 public key.
    pub agreement_public_key: Option<PublicKey>,
    /// Registered Ed25519 public key.
    pub signing_public_key: Option<PublicKey>,
}

/// List of machine identities in an organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineIdentityListResponse {
    /// Machine identities.
    pub machines: Vec<MachineIdentityDto>,
    /// Opaque cursor for the next page.
    pub next_cursor: Option<String>,
}

/// Request to remove a second-factor enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorRemoveRequest {
    /// Method to remove.
    pub method: TwoFactorMethodDto,
}

/// Request to send an email second-factor code for a pending session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorEmailSendRequest {
    /// Pending session identifier.
    pub session_id: Uuid,
}

/// Response containing a newly minted machine-identity bearer token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineTokenIssueResponse {
    /// Machine identity identifier.
    pub machine_id: Uuid,
    /// Raw bearer token (documented credential exception; stored only as SHA-256).
    pub bearer_token: SecretString,
    /// Token expiry (Unix seconds UTC).
    pub expires_at: i64,
}

/// Response starting an SSO/OIDC account-access flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SsoStartResponse {
    /// Provider authorization URL.
    pub authorization_url: String,
    /// Opaque CSRF/state token.
    pub state: String,
}

/// Callback payload completing an SSO/OIDC account-access flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SsoCallbackRequest {
    /// Authorization code from OIDC provider.
    pub code: String,
    /// State parameter for CSRF binding.
    pub state: String,
    /// Device metadata.
    pub device: DeviceDescriptor,
}

/// Operator break-glass account enable/disable request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorAccountActionRequest {
    /// Target account identifier.
    pub account_id: Uuid,
    /// Desired enabled state.
    pub enabled: bool,
}
