//! Axum HTTP adapter for Kagivault `/api/v1` JSON and `/app` Askama pages.
//!
//! Security boundaries enforced here:
//! - Strict CSP (`wasm-unsafe-eval` only for WASM, no inline script/eval).
//! - Browser sessions use `HttpOnly; SameSite=Strict` cookies (`Secure` outside
//!   dev mode) plus per-session `X-CSRF-Token` and strict `Origin` validation on
//!   state-changing requests.
//! - Native clients use `Authorization: Bearer <token>`.
//! - Authorization decisions live in `kagivault-application`; cross-account
//!   denial maps to `404 Not Found`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::response::Redirect;
use axum::routing::{delete, get, post};
use kagivault_application::ports::{
    BlobStorePort, CertificateUnitOfWorkFactory, Clock, CollectionRekeyHook, Entropy,
    EnvelopeValidatorPort, FactorCipherPort, GrantVerifierPort, IdGenerator,
    IdentityUnitOfWorkFactory, KeyBundleVerifierPort, MailerPort, OpaqueServerPort,
    OrganizationUnitOfWorkFactory, RateLimiterPort, SecretsUnitOfWorkFactory, TokenHasher,
    VaultUnitOfWorkFactory,
};
use kagivault_domain::SessionPolicy;

use crate::auth::security_headers_and_origin;

pub mod auth;
pub mod handlers;
pub mod handshake;
pub mod json;

const MAX_REQUEST_BYTES: usize = 64 * 1024;

use crate::handshake::{PendingHandshake, PendingRegistration};

/// Shared application state for the HTTP adapter.
#[derive(Clone)]
pub struct AppState {
    pub uow_factory: Arc<dyn IdentityUnitOfWorkFactory>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub ids: Arc<dyn IdGenerator>,
    pub hasher: Arc<dyn TokenHasher>,
    pub opaque: Arc<dyn OpaqueServerPort>,
    pub factor_cipher: Arc<dyn FactorCipherPort>,
    pub mailer: Arc<dyn MailerPort>,
    pub rate_limiter: Arc<dyn RateLimiterPort>,
    pub public_origin: String,
    pub invite_only: bool,
    pub dev_mode: bool,
    pub session_policy: SessionPolicy,
    pub salt_pepper: [u8; 32],
    pub(crate) trusted_proxies: Arc<Vec<ipnet::IpNet>>,
    pub org_factory: Option<Arc<dyn OrganizationUnitOfWorkFactory>>,
    pub rekey_hook: Option<Arc<dyn CollectionRekeyHook>>,
    pub vault_factory: Option<Arc<dyn VaultUnitOfWorkFactory>>,
    pub grant_verifier: Option<Arc<dyn GrantVerifierPort>>,
    pub envelope_validator: Option<Arc<dyn EnvelopeValidatorPort>>,
    pub blob_store: Option<Arc<dyn BlobStorePort>>,
    pub secrets_factory: Option<Arc<dyn SecretsUnitOfWorkFactory>>,
    pub cert_factory: Option<Arc<dyn CertificateUnitOfWorkFactory>>,
    pub key_verifier: Option<Arc<dyn KeyBundleVerifierPort>>,
    pending_registrations: Arc<Mutex<HashMap<String, PendingRegistration>>>,
    pending_logins: Arc<Mutex<HashMap<String, PendingHandshake>>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppState(<redacted>)")
    }
}

impl AppState {
    /// Sets the server-side pepper used for synthetic KDF salts.
    #[must_use]
    pub fn with_salt_pepper(mut self, pepper: [u8; 32]) -> Self {
        self.salt_pepper = pepper;
        self
    }

    /// Sets the reverse proxies whose `X-Forwarded-For` headers are trusted
    /// when resolving the client IP used for rate limiting and login
    /// handshake binding.
    #[must_use]
    pub fn with_trusted_proxies(mut self, trusted_proxies: Vec<ipnet::IpNet>) -> Self {
        self.trusted_proxies = Arc::new(trusted_proxies);
        self
    }
}

impl AppState {
    /// Constructs a new `AppState`.
    #[allow(
        clippy::too_many_arguments,
        reason = "composition root wires explicit application ports"
    )]
    pub fn new(
        uow_factory: Arc<dyn IdentityUnitOfWorkFactory>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        ids: Arc<dyn IdGenerator>,
        hasher: Arc<dyn TokenHasher>,
        opaque: Arc<dyn OpaqueServerPort>,
        factor_cipher: Arc<dyn FactorCipherPort>,
        mailer: Arc<dyn MailerPort>,
        rate_limiter: Arc<dyn RateLimiterPort>,
        public_origin: String,
        invite_only: bool,
        dev_mode: bool,
        session_policy: SessionPolicy,
    ) -> Self {
        Self {
            uow_factory,
            clock,
            entropy,
            ids,
            hasher,
            opaque,
            factor_cipher,
            mailer,
            rate_limiter,
            public_origin,
            invite_only,
            dev_mode,
            session_policy,
            salt_pepper: [0u8; 32],
            trusted_proxies: Arc::new(Vec::new()),
            org_factory: None,
            rekey_hook: None,
            vault_factory: None,
            grant_verifier: None,
            envelope_validator: None,
            blob_store: None,
            secrets_factory: None,
            cert_factory: None,
            key_verifier: None,
            pending_registrations: Arc::new(Mutex::new(HashMap::new())),
            pending_logins: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attaches Organization/Audit/Outbox persistence and the Vault rekey hook.
    #[must_use]
    pub fn with_organization(
        mut self,
        org_factory: Arc<dyn OrganizationUnitOfWorkFactory>,
        rekey_hook: Arc<dyn CollectionRekeyHook>,
    ) -> Self {
        self.org_factory = Some(org_factory);
        self.rekey_hook = Some(rekey_hook);
        self
    }

    /// Attaches Vault persistence, envelope/grant verifiers, and blob storage.
    #[must_use]
    pub fn with_vault(
        mut self,
        vault_factory: Arc<dyn VaultUnitOfWorkFactory>,
        grant_verifier: Arc<dyn GrantVerifierPort>,
        envelope_validator: Arc<dyn EnvelopeValidatorPort>,
        blob_store: Arc<dyn BlobStorePort>,
    ) -> Self {
        self.vault_factory = Some(vault_factory);
        self.grant_verifier = Some(grant_verifier);
        self.envelope_validator = Some(envelope_validator);
        self.blob_store = Some(blob_store);
        self
    }

    /// Attaches Infrastructure Secrets persistence.
    #[must_use]
    pub fn with_secrets(mut self, secrets_factory: Arc<dyn SecretsUnitOfWorkFactory>) -> Self {
        self.secrets_factory = Some(secrets_factory);
        self
    }

    /// Attaches the certificate inventory store.
    #[must_use]
    pub fn with_certificates(
        mut self,
        cert_factory: Arc<dyn CertificateUnitOfWorkFactory>,
    ) -> Self {
        self.cert_factory = Some(cert_factory);
        self
    }

    /// Attaches the account public key bundle verifier.
    #[must_use]
    pub fn with_key_verifier(mut self, verifier: Arc<dyn KeyBundleVerifierPort>) -> Self {
        self.key_verifier = Some(verifier);
        self
    }
}

/// Builds the Axum router with security headers, body limits, `/api/v1`, and `/app`.
pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/version", get(handlers::identity::get_version))
        .route(
            "/auth/register/start",
            post(handlers::identity::post_register_start),
        )
        .route(
            "/auth/register/finish",
            post(handlers::identity::post_register_finish),
        )
        .route("/auth/kdf-salt", post(handlers::identity::post_kdf_salt))
        .route(
            "/auth/opaque/start",
            post(handlers::identity::post_login_start),
        )
        .route(
            "/auth/opaque/finish",
            post(handlers::identity::post_login_finish),
        )
        .route("/auth/session", get(handlers::identity::get_session_info))
        .route("/auth/logout", post(handlers::identity::post_logout))
        .route(
            "/auth/verify-email",
            post(handlers::identity::post_verify_email),
        )
        .route(
            "/auth/resend-verification",
            post(handlers::identity::post_resend_verification),
        )
        .route("/auth/sessions", get(handlers::identity::get_sessions))
        .route(
            "/auth/session/refresh",
            post(handlers::identity::post_session_refresh),
        )
        .route(
            "/auth/session/revoke",
            post(handlers::identity::post_session_revoke),
        )
        .route(
            "/auth/2fa/enroll",
            post(handlers::identity::post_two_factor_enroll),
        )
        .route(
            "/auth/2fa/verify",
            post(handlers::identity::post_two_factor_verify),
        )
        .route(
            "/auth/2fa/status",
            get(handlers::identity::get_two_factor_status),
        )
        .route(
            "/auth/2fa/enroll/verify",
            post(handlers::identity::post_two_factor_enroll_verify),
        )
        .route(
            "/auth/2fa/email/send",
            post(handlers::identity::post_two_factor_email_send),
        )
        .route(
            "/auth/2fa/remove",
            post(handlers::identity::post_two_factor_remove),
        )
        .route(
            "/auth/recovery/start",
            post(handlers::identity::post_recovery_start),
        )
        .route(
            "/auth/recovery/finish",
            post(handlers::identity::post_recovery_finish),
        )
        .route("/auth/sso/start", post(handlers::identity::post_sso_start))
        .route(
            "/auth/sso/callback",
            post(handlers::identity::post_sso_callback),
        )
        .route(
            "/orgs",
            post(handlers::org::post_create_org).get(handlers::org::get_orgs),
        )
        .route(
            "/orgs/{org_id}/members",
            get(handlers::org::get_org_members),
        )
        .route(
            "/orgs/{org_id}/invitations",
            post(handlers::org::post_invite_member).get(handlers::org::get_org_invitations),
        )
        .route(
            "/orgs/invitations/accept",
            post(handlers::org::post_accept_org_invitation),
        )
        .route(
            "/orgs/{org_id}/groups",
            post(handlers::org::post_create_group).get(handlers::org::get_org_groups),
        )
        .route(
            "/orgs/{org_id}/groups/{group_id}/members",
            post(handlers::org::post_add_group_member),
        )
        .route(
            "/orgs/{org_id}/policies",
            post(handlers::org::post_set_org_policy).get(handlers::org::get_org_policies),
        )
        .route(
            "/orgs/{org_id}/collections",
            get(handlers::vault::get_org_collections),
        )
        .route(
            "/orgs/{org_id}/certificates",
            post(handlers::org::post_add_certificate).get(handlers::org::get_certificates),
        )
        .route(
            "/orgs/{org_id}/certificates/alerts",
            get(handlers::org::get_certificate_alerts),
        )
        .route(
            "/orgs/{org_id}/certificates/{cert_id}",
            delete(handlers::org::delete_certificate),
        )
        .route(
            "/orgs/{org_id}/machines",
            post(handlers::identity::post_create_machine).get(handlers::identity::get_machines),
        )
        .route(
            "/machines/{machine_id}/tokens",
            post(handlers::identity::post_issue_machine_token)
                .delete(handlers::identity::delete_machine_token),
        )
        .route(
            "/machines/{machine_id}",
            delete(handlers::identity::delete_machine),
        )
        .route(
            "/orgs/{org_id}/offboard",
            post(handlers::org::post_offboard_member),
        )
        .route("/orgs/{org_id}/audit", get(handlers::org::get_org_audit))
        .route("/vaults", post(handlers::vault::post_create_vault))
        .route(
            "/collections",
            post(handlers::vault::post_create_collection),
        )
        .route(
            "/collections/{collection_id}/access",
            post(handlers::vault::post_collection_access)
                .get(handlers::vault::get_collection_access),
        )
        .route(
            "/collections/{collection_id}/access/{account_id}",
            delete(handlers::vault::delete_collection_access),
        )
        .route(
            "/collections/{collection_id}/grants",
            post(handlers::vault::post_upload_collection_grant)
                .get(handlers::vault::get_collection_grants),
        )
        .route("/items", post(handlers::vault::post_create_item))
        .route("/items/{item_id}", post(handlers::vault::post_update_item))
        .route(
            "/items/{item_id}",
            delete(handlers::vault::delete_vault_item),
        )
        .route("/attachments", post(handlers::vault::post_start_attachment))
        .route(
            "/attachments/{att_id}/chunks",
            post(handlers::vault::post_upload_chunk),
        )
        .route(
            "/travel-mode",
            post(handlers::vault::post_travel_mode).get(handlers::vault::get_travel_mode),
        )
        .route("/sync", get(handlers::vault::get_sync))
        .route("/sync/events", get(handlers::vault::get_sync_events))
        .route(
            "/secrets/projects",
            post(handlers::secrets::post_create_project).get(handlers::secrets::get_projects),
        )
        .route(
            "/secrets/projects/{project_id}/environments",
            post(handlers::secrets::post_create_environment)
                .get(handlers::secrets::get_environments),
        )
        .route(
            "/secrets/environments/{env_id}/items",
            post(handlers::secrets::post_publish_secret)
                .get(handlers::secrets::get_environment_secrets),
        )
        .route(
            "/secrets/environments/{env_id}/access",
            post(handlers::secrets::post_environment_access)
                .get(handlers::secrets::get_environment_access),
        )
        .route(
            "/secrets/environments/{env_id}/access/{account_id}",
            delete(handlers::secrets::delete_environment_access),
        )
        .route(
            "/secrets/environments/{env_id}/grants",
            post(handlers::secrets::post_machine_grant).get(handlers::secrets::get_machine_grants),
        )
        .route(
            "/secrets/environments/{env_id}/grants/{machine_id}",
            delete(handlers::secrets::delete_machine_grant),
        )
        .route(
            "/secrets/items/{secret_id}/versions",
            get(handlers::secrets::get_secret_versions),
        )
        .route(
            "/secrets/items/{secret_id}/rollback",
            post(handlers::secrets::post_rollback_secret),
        )
        .route(
            "/secrets/items/{secret_id}/rotation",
            post(handlers::secrets::post_set_rotation),
        )
        .route(
            "/secrets/environments/{env_id}/machine-read",
            get(handlers::secrets::get_machine_environment_secrets),
        )
        .layer(middleware::from_fn(auth::api_no_store));

    let mut app_pages = Router::new()
        .route("/login", get(handlers::pages::get_login_page))
        .route("/vault", get(handlers::pages::get_login_page))
        .route("/account", get(handlers::pages::get_account_page))
        .route("/assets/app.css", get(handlers::pages::get_app_css))
        .route("/assets/app.js", get(handlers::pages::get_app_js))
        .route("/assets/theme.js", get(handlers::pages::get_theme_js))
        .route("/assets/ui.js", get(handlers::pages::get_ui_js))
        .route("/assets/htmx.min.js", get(handlers::pages::get_htmx_js))
        .route(
            "/assets/kagivault_web_wasm.js",
            get(handlers::pages::get_wasm_js),
        )
        .route(
            "/assets/kagivault_web_wasm_bg.wasm",
            get(handlers::pages::get_wasm_bin),
        )
        .route("/orgs", get(handlers::org::get_orgs_page))
        .route("/orgs/{org_id}", get(handlers::org::get_org_page));
    if state.dev_mode {
        app_pages = app_pages.route("/design", get(handlers::pages::get_design_page));
    }
    let app_pages = app_pages.layer(middleware::from_fn(auth::api_no_store));

    Router::new()
        .route("/", get(|| async { Redirect::temporary("/app/vault") }))
        .nest("/api/v1", api)
        .nest("/app", app_pages)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_and_origin,
        ))
        .with_state(state)
}
