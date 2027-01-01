//! Kagivault server binary entrypoint and operator CLI subcommands.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_adapter_mysql::MySqlStore;
use kagivault_adapter_postgres::PgStore;
use kagivault_adapter_sqlite::SqliteStore;
use kagivault_application::identity::verify_email;
use kagivault_application::organization::process_next_outbox_job;
use kagivault_application::ports::{
    CertificateUnitOfWorkFactory, CollectionRekeyHook, IdentityUnitOfWorkFactory, MailerPort,
    OrganizationUnitOfWorkFactory, SecretsUnitOfWorkFactory, StoreError, VaultUnitOfWorkFactory,
};
use kagivault_domain::{AccountId, Email, OrganizationId, Seconds, SessionPolicy};
use kagivault_server::opaque_setup::{init_opaque_setup, load_opaque_setup};
use kagivault_server::operator::{bootstrap_invitation, set_account_enabled};
use kagivault_server::outbox::handle_outbox_job;
use kagivault_server::{
    AppState, Config, CryptoEnvelopeValidator, CryptoFactorCipher, CryptoGrantVerifier,
    CryptoKeyBundleVerifier, CryptoOpaqueServer, InMemoryRateLimiter, LocalFsBlobStore, OsEntropy,
    SecretBytes, Sha256TokenHasher, SinkMailer, SmtpMailer, SystemClock, UuidV7Generator,
    http_router,
};
use tokio::sync::watch;
use uuid::Uuid;

struct VaultCollectionRekeyHook {
    org: Arc<dyn OrganizationUnitOfWorkFactory>,
    vault: Arc<dyn VaultUnitOfWorkFactory>,
    secrets: Arc<dyn SecretsUnitOfWorkFactory>,
}

#[async_trait]
impl CollectionRekeyHook for VaultCollectionRekeyHook {
    async fn remaining_grant_holders(
        &self,
        organization_id: OrganizationId,
        removed_account_id: AccountId,
    ) -> Result<usize, StoreError> {
        let active_accounts = {
            let mut org_uow = self.org.begin().await?;
            org_uow
                .list_memberships(organization_id)
                .await?
                .into_iter()
                .filter(|m| {
                    m.status() == kagivault_domain::MembershipStatus::Active
                        && m.account_id() != removed_account_id
                })
                .map(|m| m.account_id())
                .collect::<Vec<_>>()
        };
        let mut uow = self.vault.begin().await?;
        let collections = uow.list_collections_by_org(organization_id).await?;
        let mut min_holders: Option<usize> = None;
        for col in collections {
            let grants = uow.list_grants_for_collection(col.id()).await?;
            let active_other = grants
                .into_iter()
                .filter(|g| {
                    g.revoked_at().is_none()
                        && g.recipient_account_id() != removed_account_id
                        && active_accounts.contains(&g.recipient_account_id())
                })
                .count();
            min_holders = Some(min_holders.map_or(active_other, |m| m.min(active_other)));
        }
        Ok(min_holders.unwrap_or(1))
    }

    async fn revoke_member_access(
        &self,
        organization_id: OrganizationId,
        removed_account_id: AccountId,
        now: kagivault_domain::Timestamp,
    ) -> Result<(), StoreError> {
        // Revoke collection permissions and key grants in the org.
        let collections = {
            let mut uow = self.vault.begin().await?;
            let collections = uow.list_collections_by_org(organization_id).await?;
            for col in &collections {
                let mut grants = uow.list_grants_for_collection(col.id()).await?;
                for grant in &mut grants {
                    if grant.recipient_account_id() == removed_account_id {
                        grant.revoke(now);
                        uow.put_key_grant(grant).await?;
                    }
                }
                if let Some(mut access) = uow
                    .get_collection_access(col.id(), removed_account_id)
                    .await?
                {
                    access.revoke(now);
                    uow.put_collection_access(&access).await?;
                }
            }
            uow.commit().await?;
            collections
        };
        let _ = collections;

        // Revoke environment permissions for every project in the org.
        let mut sec_uow = self.secrets.begin().await?;
        let projects = sec_uow.list_projects_by_org(organization_id).await?;
        for project in projects {
            let envs = sec_uow.list_environments_by_project(project.id()).await?;
            for env in envs {
                if let Some(mut access) = sec_uow
                    .get_environment_access(env.id(), removed_account_id)
                    .await?
                {
                    access.revoke(now);
                    sec_uow.put_environment_access(&access).await?;
                }
            }
        }
        sec_uow.commit().await?;
        Ok(())
    }
}

fn build_mailer(config: &mut Config) -> Result<Arc<dyn MailerPort>, Box<dyn std::error::Error>> {
    match config.mail.take() {
        Some(mail) => Ok(Arc::new(SmtpMailer::new(
            mail,
            config.public_origin.as_str(),
        ))),
        None if config.dev_mode => Ok(Arc::new(SinkMailer::default())),
        None => Err("KAGIVAULT_MAIL_HOST is required outside dev mode".into()),
    }
}

fn build_app_state<S>(
    store: Arc<S>,
    config: &Config,
    opaque: Arc<CryptoOpaqueServer>,
    mailer: Arc<dyn MailerPort>,
) -> Result<AppState, Box<dyn std::error::Error>>
where
    S: IdentityUnitOfWorkFactory
        + OrganizationUnitOfWorkFactory
        + VaultUnitOfWorkFactory
        + SecretsUnitOfWorkFactory
        + CertificateUnitOfWorkFactory
        + 'static,
{
    let cipher = Arc::new(CryptoFactorCipher::new(
        SecretBytes::new(*config.server_master_key()),
        config.server_key_id,
    ));
    let idle = Seconds::from_secs(config.session_idle_ttl.as_secs());
    let absolute = Seconds::from_secs(config.session_absolute_ttl.as_secs());
    let session_policy = SessionPolicy::new(idle, absolute)?;
    let origin = config
        .public_origin
        .as_str()
        .trim_end_matches('/')
        .to_owned();

    let org_factory: Arc<dyn OrganizationUnitOfWorkFactory> = store.clone();
    let vault_factory: Arc<dyn VaultUnitOfWorkFactory> = store.clone();
    let secrets_factory: Arc<dyn SecretsUnitOfWorkFactory> = store.clone();
    let rekey_hook = Arc::new(VaultCollectionRekeyHook {
        org: org_factory.clone(),
        vault: vault_factory.clone(),
        secrets: secrets_factory.clone(),
    });

    let state = AppState::new(
        store.clone(),
        Arc::new(SystemClock),
        Arc::new(OsEntropy),
        Arc::new(UuidV7Generator),
        Arc::new(Sha256TokenHasher),
        opaque,
        cipher,
        mailer,
        Arc::new(InMemoryRateLimiter::default()),
        origin,
        config.invite_only,
        config.dev_mode,
        session_policy,
    )
    .with_organization(store.clone(), rekey_hook)
    .with_vault(
        vault_factory,
        Arc::new(CryptoGrantVerifier),
        Arc::new(CryptoEnvelopeValidator),
        Arc::new(LocalFsBlobStore::new(config.attachment_dir.clone())),
    )
    .with_secrets(secrets_factory)
    .with_certificates(store.clone())
    .with_key_verifier(Arc::new(CryptoKeyBundleVerifier))
    .with_salt_pepper(*config.server_master_key())
    .with_trusted_proxies(config.trusted_proxies.clone());

    Ok(state)
}

async fn run_for_store<S>(
    backend_name: &'static str,
    store: Arc<S>,
    mut config: Config,
    args: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: IdentityUnitOfWorkFactory
        + OrganizationUnitOfWorkFactory
        + VaultUnitOfWorkFactory
        + SecretsUnitOfWorkFactory
        + CertificateUnitOfWorkFactory
        + 'static,
{
    match args.first().map(String::as_str) {
        Some("bootstrap-invite") => {
            let mailer = build_mailer(&mut config)?;
            let email_raw = args
                .get(1)
                .ok_or("usage: kagivault-server bootstrap-invite <email> [ttl_secs]")?;
            let ttl_secs: u64 = args
                .get(2)
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(86_400);
            let email = Email::parse(email_raw)?;
            let res = bootstrap_invitation(
                &*store,
                &SystemClock,
                &UuidV7Generator,
                &OsEntropy,
                &Sha256TokenHasher,
                &*mailer,
                email,
                Seconds::from_secs(ttl_secs),
            )
            .await?;
            println!("invitation_id={}", res.invitation.id.as_uuid());
            println!(
                "invitation_token={}",
                STANDARD.encode(res.invitation.raw_token)
            );
            Ok(())
        }
        Some("set-account-enabled") => {
            let id_raw = args
                .get(1)
                .ok_or("usage: kagivault-server set-account-enabled <account_id> <true|false>")?;
            let enabled: bool = args
                .get(2)
                .ok_or("usage: kagivault-server set-account-enabled <account_id> <true|false>")?
                .parse()?;
            let account_id = AccountId::from_uuid(Uuid::parse_str(id_raw)?);
            set_account_enabled(&*store, &SystemClock, account_id, enabled).await?;
            println!("account={} enabled={enabled}", account_id.as_uuid());
            Ok(())
        }
        Some("verify-email") => {
            let id_raw = args
                .get(1)
                .ok_or("usage: kagivault-server verify-email <account_id>")?;
            let account_id = AccountId::from_uuid(Uuid::parse_str(id_raw)?);
            verify_email(&*store, &SystemClock, account_id).await?;
            println!("account={} email_verified=true", account_id.as_uuid());
            Ok(())
        }
        None | Some("serve") => {
            let opaque = Arc::new(load_opaque_setup(&config.opaque_setup_path)?);
            let mailer = build_mailer(&mut config)?;
            let state = build_app_state(store.clone(), &config, opaque, mailer)?;
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

            let worker_store = store.clone();
            let worker_handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(2));
                loop {
                    tokio::select! {
                        _ = interval.tick() => {
                            let identity = Arc::clone(&worker_store);
                            if let Err(error) = process_next_outbox_job(
                                &*worker_store,
                                &SystemClock,
                                "kagivault-server",
                                Seconds::from_secs(30),
                                Seconds::from_secs(30),
                                move |job| {
                                    let identity = Arc::clone(&identity);
                                    async move {
                                        handle_outbox_job(&job, &*identity)
                                            .await
                                            .map_err(|_| ())
                                    }
                                },
                            ).await {
                                eprintln!("outbox worker error: {error}");
                            }
                        }
                        _ = shutdown_rx.changed() => break,
                    }
                }
            });

            let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
            eprintln!(
                "kagivault-server listening on {} (db={}, origin={}, dev_mode={})",
                config.bind_addr,
                backend_name,
                config.public_origin.as_str(),
                config.dev_mode,
            );

            let app =
                http_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    #[cfg(unix)]
                    {
                        let mut terminate = tokio::signal::unix::signal(
                            tokio::signal::unix::SignalKind::terminate(),
                        )
                        .expect("install SIGTERM handler");
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = terminate.recv() => {}
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                    let _ = shutdown_tx.send(true);
                })
                .await?;
            let _ = worker_handle.await;
            Ok(())
        }
        Some(other) => Err(format!("unknown subcommand: {other}").into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("init-opaque-setup") {
        let path = match args.get(1) {
            Some(path) => std::path::PathBuf::from(path),
            None => std::path::PathBuf::from(
                std::env::var("KAGIVAULT_OPAQUE_SETUP_FILE")
                    .map_err(|_| "KAGIVAULT_OPAQUE_SETUP_FILE is required when no path is given")?,
            ),
        };
        init_opaque_setup(&path)?;
        println!("opaque_setup={} initialized", path.display());
        return Ok(());
    }
    let config = Config::from_env()?;
    let db_url = config.database_url();

    if db_url.starts_with("postgres://") || db_url.starts_with("postgresql://") {
        let store = Arc::new(PgStore::connect(db_url).await?);
        store.migrate().await?;
        run_for_store("postgres", store, config, args).await
    } else if db_url.starts_with("mysql://") {
        let store = Arc::new(MySqlStore::connect(db_url).await?);
        store.migrate().await?;
        run_for_store("mysql", store, config, args).await
    } else if db_url.starts_with("sqlite://") {
        let store = Arc::new(SqliteStore::connect(db_url).await?);
        store.migrate().await?;
        run_for_store("sqlite", store, config, args).await
    } else {
        Err("unsupported database URL scheme; expected postgres://, mysql://, or sqlite://".into())
    }
}
