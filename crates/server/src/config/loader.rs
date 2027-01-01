//! Fail-closed, environment-based server configuration.
//!
//! Every setting is validated at startup. Missing, malformed, or inconsistent
//! values produce [`ConfigError`] naming the setting, never its value. Secret
//! settings are held in [`SecretBytes`] or [`SecretVec`] and are redacted from
//! `Debug` output.

use core::fmt;
use core::net::{IpAddr, SocketAddr};
use core::str::FromStr;
use core::time::Duration;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ipnet::IpNet;
use url::Url;

use crate::secret::{SecretBytes, SecretVec};

/// Idle session TTL must not exceed one day.
pub const MAX_IDLE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Absolute session TTL must not exceed ninety days.
pub const MAX_ABSOLUTE_TTL: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// Absolute session TTL must be at least five minutes.
pub const MIN_ABSOLUTE_TTL: Duration = Duration::from_secs(5 * 60);

/// Why configuration was rejected.
///
/// Messages name the setting and the rule; they never echo a setting's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    setting: &'static str,
    problem: &'static str,
}

impl ConfigError {
    const fn new(setting: &'static str, problem: &'static str) -> Self {
        Self { setting, problem }
    }

    /// The setting that failed validation.
    #[must_use]
    pub const fn setting(&self) -> &'static str {
        self.setting
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid configuration: {} {}",
            self.setting, self.problem
        )
    }
}

impl core::error::Error for ConfigError {}

/// Transport security mode for the SMTP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailTlsMode {
    /// Connect in plaintext and upgrade with STARTTLS before authenticating.
    Starttls,
    /// Connect over implicit TLS (typically port 465).
    Implicit,
}

/// SMTP settings for verification, invitation, and emergency mail.
pub struct MailConfig {
    /// SMTP host.
    pub host: String,
    /// SMTP port.
    pub port: u16,
    /// Required TLS upgrade mode.
    pub tls_mode: MailTlsMode,
    /// SMTP username.
    pub username: String,
    /// SMTP password.
    pub password: SecretVec,
    /// Envelope sender address.
    pub from: String,
}

impl fmt::Debug for MailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("from", &self.from)
            .finish()
    }
}

/// Optional SSO settings.
pub struct OidcConfig {
    /// Issuer URL.
    pub issuer: Url,
    /// Client identifier.
    pub client_id: String,
    /// Client secret.
    pub client_secret: SecretVec,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer.as_str())
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .finish()
    }
}

/// Validated server configuration.
pub struct Config {
    /// Public origin clients use; scheme, canonical host, and effective port.
    pub public_origin: Url,
    /// Peers allowed to supply forwarded headers.
    pub trusted_proxies: Vec<IpNet>,
    /// Database connection URL, possibly containing a password.
    database_url: SecretVec,
    /// Listen address.
    pub bind_addr: SocketAddr,
    /// Idle session lifetime.
    pub session_idle_ttl: Duration,
    /// Absolute session lifetime.
    pub session_absolute_ttl: Duration,
    /// 128-bit identifier of this deployment's server key.
    pub server_key_id: [u8; 16],
    /// Deployment master key.
    server_master_key: SecretBytes<32>,
    /// Protected file holding the persisted OPAQUE server setup.
    pub opaque_setup_path: PathBuf,
    /// Whether invitation-only registration is enforced.
    pub invite_only: bool,
    /// Local attachment storage directory.
    pub attachment_dir: PathBuf,
    /// Per-account and per-organization attachment quota in bytes.
    pub attachment_quota_bytes: u64,
    /// Explicit development mode.
    pub dev_mode: bool,
    /// SMTP settings when mail is configured.
    pub mail: Option<MailConfig>,
    /// SSO settings when enabled.
    pub oidc: Option<OidcConfig>,
}

impl Config {
    /// Reads and validates configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_map(&std::env::vars().collect())
    }

    /// Reads and validates configuration from an explicit map.
    pub fn from_map(vars: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let env = Env { vars };

        let dev_mode = env.bool("KAGIVAULT_DEV_MODE", false)?;
        let public_origin = validate_origin(&env.required("KAGIVAULT_PUBLIC_ORIGIN")?, dev_mode)?;

        let trusted_proxies = match env.optional("KAGIVAULT_TRUSTED_PROXIES") {
            None => Vec::new(),
            Some(value) => value
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| {
                    IpNet::from_str(part).map_err(|_| {
                        ConfigError::new("KAGIVAULT_TRUSTED_PROXIES", "is not a CIDR list")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        };

        let database_url = env.required("KAGIVAULT_DATABASE_URL")?;
        let scheme = database_url
            .split_once("://")
            .map(|(scheme, _)| scheme)
            .unwrap_or_default();
        if !matches!(scheme, "postgres" | "postgresql" | "mysql" | "sqlite") {
            return Err(ConfigError::new(
                "KAGIVAULT_DATABASE_URL",
                "must use a postgres, postgresql, mysql, or sqlite scheme",
            ));
        }

        let bind_addr = SocketAddr::from_str(&env.required("KAGIVAULT_BIND_ADDR")?)
            .map_err(|_| ConfigError::new("KAGIVAULT_BIND_ADDR", "is not a socket address"))?;

        let session_idle_ttl = env.duration("KAGIVAULT_SESSION_IDLE_TTL")?;
        let session_absolute_ttl = env.duration("KAGIVAULT_SESSION_ABSOLUTE_TTL")?;
        if session_idle_ttl > MAX_IDLE_TTL {
            return Err(ConfigError::new(
                "KAGIVAULT_SESSION_IDLE_TTL",
                "exceeds the one-day policy maximum",
            ));
        }
        if session_absolute_ttl < MIN_ABSOLUTE_TTL || session_absolute_ttl > MAX_ABSOLUTE_TTL {
            return Err(ConfigError::new(
                "KAGIVAULT_SESSION_ABSOLUTE_TTL",
                "is outside the five-minute to ninety-day policy range",
            ));
        }
        if session_idle_ttl > session_absolute_ttl {
            return Err(ConfigError::new(
                "KAGIVAULT_SESSION_IDLE_TTL",
                "must not exceed KAGIVAULT_SESSION_ABSOLUTE_TTL",
            ));
        }

        let server_key_id = parse_hex_16(&env.required("KAGIVAULT_SERVER_KEY_ID")?)?;

        let server_master_key = load_master_key(&env)?;
        let opaque_setup_path = PathBuf::from(env.required("KAGIVAULT_OPAQUE_SETUP_FILE")?);

        let invite_only = env.bool("KAGIVAULT_INVITE_ONLY", true)?;
        if !invite_only && !(dev_mode && public_origin.scheme() == "http") {
            return Err(ConfigError::new(
                "KAGIVAULT_INVITE_ONLY",
                "can be disabled only in dev mode with a non-production origin",
            ));
        }

        let attachment_dir = PathBuf::from(env.required("KAGIVAULT_ATTACHMENT_DIR")?);
        if !attachment_dir.is_dir() {
            return Err(ConfigError::new(
                "KAGIVAULT_ATTACHMENT_DIR",
                "must be an existing directory",
            ));
        }

        let attachment_quota_bytes = env
            .required("KAGIVAULT_ATTACHMENT_QUOTA_BYTES")?
            .parse::<u64>()
            .map_err(|_| {
                ConfigError::new(
                    "KAGIVAULT_ATTACHMENT_QUOTA_BYTES",
                    "is not a positive integer",
                )
            })?;
        if attachment_quota_bytes == 0 {
            return Err(ConfigError::new(
                "KAGIVAULT_ATTACHMENT_QUOTA_BYTES",
                "must be positive",
            ));
        }

        let mail = load_mail(&env)?;
        let oidc = load_oidc(&env, dev_mode)?;

        Ok(Self {
            public_origin,
            trusted_proxies,
            database_url: SecretVec::new(database_url.into_bytes()),
            bind_addr,
            session_idle_ttl,
            session_absolute_ttl,
            server_key_id,
            server_master_key,
            opaque_setup_path,
            invite_only,
            attachment_dir,
            attachment_quota_bytes,
            dev_mode,
            mail,
            oidc,
        })
    }

    /// Borrows the validated database URL bytes as UTF-8.
    ///
    /// The URL can contain a password and must not be logged.
    #[must_use]
    pub fn database_url(&self) -> &str {
        core::str::from_utf8(self.database_url.expose()).unwrap_or_default()
    }

    /// Borrows the deployment master key.
    #[must_use]
    pub fn server_master_key(&self) -> &[u8; 32] {
        self.server_master_key.expose()
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("public_origin", &self.public_origin.as_str())
            .field("trusted_proxies", &self.trusted_proxies)
            .field("database_url", &self.database_url)
            .field("bind_addr", &self.bind_addr)
            .field("session_idle_ttl", &self.session_idle_ttl)
            .field("session_absolute_ttl", &self.session_absolute_ttl)
            .field("server_key_id", &self.server_key_id)
            .field("server_master_key", &self.server_master_key)
            .field("opaque_setup_path", &self.opaque_setup_path)
            .field("invite_only", &self.invite_only)
            .field("attachment_dir", &self.attachment_dir)
            .field("attachment_quota_bytes", &self.attachment_quota_bytes)
            .field("dev_mode", &self.dev_mode)
            .field("mail", &self.mail)
            .field("oidc", &self.oidc)
            .finish()
    }
}

struct Env<'a> {
    vars: &'a BTreeMap<String, String>,
}

impl Env<'_> {
    fn optional(&self, name: &'static str) -> Option<String> {
        self.vars
            .get(name)
            .filter(|value| !value.trim().is_empty())
            .cloned()
    }

    fn required(&self, name: &'static str) -> Result<String, ConfigError> {
        self.optional(name)
            .ok_or_else(|| ConfigError::new(name, "is required"))
    }

    fn bool(&self, name: &'static str, default: bool) -> Result<bool, ConfigError> {
        match self.optional(name) {
            None => Ok(default),
            Some(value) if value.eq_ignore_ascii_case("true") => Ok(true),
            Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
            Some(_) => Err(ConfigError::new(name, "must be true or false")),
        }
    }

    fn duration(&self, name: &'static str) -> Result<Duration, ConfigError> {
        let value = self.required(name)?;
        let seconds = value
            .parse::<u64>()
            .map_err(|_| ConfigError::new(name, "must be a positive number of seconds"))?;
        if seconds == 0 {
            return Err(ConfigError::new(name, "must be positive"));
        }
        Ok(Duration::from_secs(seconds))
    }
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    IpAddr::from_str(host).is_ok_and(|ip| ip.is_loopback())
}

fn validate_origin(raw: &str, dev_mode: bool) -> Result<Url, ConfigError> {
    let origin = Url::parse(raw)
        .map_err(|_| ConfigError::new("KAGIVAULT_PUBLIC_ORIGIN", "is not a valid URL"))?;
    if !matches!(origin.scheme(), "http" | "https") {
        return Err(ConfigError::new(
            "KAGIVAULT_PUBLIC_ORIGIN",
            "must use http or https",
        ));
    }
    if origin.host_str().is_none() {
        return Err(ConfigError::new(
            "KAGIVAULT_PUBLIC_ORIGIN",
            "must include a host",
        ));
    }
    if origin.port_or_known_default().is_none() {
        return Err(ConfigError::new(
            "KAGIVAULT_PUBLIC_ORIGIN",
            "must include an explicit or default port",
        ));
    }
    if !origin.username().is_empty() || origin.password().is_some() {
        return Err(ConfigError::new(
            "KAGIVAULT_PUBLIC_ORIGIN",
            "must not include credentials",
        ));
    }
    if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
        return Err(ConfigError::new(
            "KAGIVAULT_PUBLIC_ORIGIN",
            "must be an origin without path, query, or fragment",
        ));
    }
    let host = origin.host_str().unwrap_or_default();
    if dev_mode && !is_loopback_host(host) {
        return Err(ConfigError::new(
            "KAGIVAULT_DEV_MODE",
            "requires a loopback public origin",
        ));
    }
    if !dev_mode && origin.scheme() != "https" {
        return Err(ConfigError::new(
            "KAGIVAULT_PUBLIC_ORIGIN",
            "requires https outside dev mode",
        ));
    }
    Ok(origin)
}

fn parse_hex_16(raw: &str) -> Result<[u8; 16], ConfigError> {
    let trimmed = raw.trim();
    let bytes = if let Some(hex) = trimmed.strip_prefix("0x") {
        hex
    } else {
        trimmed
    };
    if bytes.len() != 32 {
        return Err(ConfigError::new(
            "KAGIVAULT_SERVER_KEY_ID",
            "must be 16 bytes of hex",
        ));
    }
    let mut out = [0u8; 16];
    for (index, chunk) in bytes.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = core::str::from_utf8(chunk.as_slice())
            .map_err(|_| ConfigError::new("KAGIVAULT_SERVER_KEY_ID", "must be hex"))?;
        out[index] = u8::from_str_radix(text, 16)
            .map_err(|_| ConfigError::new("KAGIVAULT_SERVER_KEY_ID", "must be hex"))?;
    }
    Ok(out)
}

fn parse_hex_32(raw: &str) -> Result<[u8; 32], ConfigError> {
    let trimmed = raw.trim();
    let bytes = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if bytes.len() != 64 {
        return Err(ConfigError::new(
            "KAGIVAULT_SERVER_MASTER_KEY",
            "must be 32 bytes of hex",
        ));
    }
    let mut out = [0u8; 32];
    for (index, chunk) in bytes.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = core::str::from_utf8(chunk.as_slice())
            .map_err(|_| ConfigError::new("KAGIVAULT_SERVER_MASTER_KEY", "must be hex"))?;
        out[index] = u8::from_str_radix(text, 16)
            .map_err(|_| ConfigError::new("KAGIVAULT_SERVER_MASTER_KEY", "must be hex"))?;
    }
    Ok(out)
}

fn load_master_key(env: &Env<'_>) -> Result<SecretBytes<32>, ConfigError> {
    let inline = env.optional("KAGIVAULT_SERVER_MASTER_KEY");
    let file = env.optional("KAGIVAULT_SERVER_MASTER_KEY_FILE");
    let raw = match (inline, file) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::new(
                "KAGIVAULT_SERVER_MASTER_KEY",
                "must be set either inline or by file, not both",
            ));
        }
        (Some(value), None) => value,
        (None, Some(path)) => {
            let metadata = fs::metadata(&path).map_err(|_| {
                ConfigError::new("KAGIVAULT_SERVER_MASTER_KEY_FILE", "cannot be read")
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(ConfigError::new(
                        "KAGIVAULT_SERVER_MASTER_KEY_FILE",
                        "must not be readable by group or others",
                    ));
                }
            }
            fs::read_to_string(path).map_err(|_| {
                ConfigError::new("KAGIVAULT_SERVER_MASTER_KEY_FILE", "cannot be read")
            })?
        }
        (None, None) => {
            return Err(ConfigError::new(
                "KAGIVAULT_SERVER_MASTER_KEY",
                "is required",
            ));
        }
    };
    let key = parse_hex_32(&raw)?;
    let mut raw = raw;
    use zeroize::Zeroize;
    raw.zeroize();
    Ok(SecretBytes::new(key))
}

fn load_mail(env: &Env<'_>) -> Result<Option<MailConfig>, ConfigError> {
    const PREFIX: &str = "KAGIVAULT_MAIL_";
    if !env
        .vars
        .iter()
        .any(|(key, value)| key.starts_with(PREFIX) && !value.trim().is_empty())
    {
        return Ok(None);
    }
    let host = env.required("KAGIVAULT_MAIL_HOST")?;
    let port = env
        .required("KAGIVAULT_MAIL_PORT")?
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| ConfigError::new("KAGIVAULT_MAIL_PORT", "must be a port number"))?;
    let username = env.required("KAGIVAULT_MAIL_USERNAME")?;
    let password = env.required("KAGIVAULT_MAIL_PASSWORD")?;
    let from = env.required("KAGIVAULT_MAIL_FROM")?;
    if !from.contains('@') || from.contains(['\r', '\n']) {
        return Err(ConfigError::new(
            "KAGIVAULT_MAIL_FROM",
            "must be an email address",
        ));
    }
    let tls_mode = match env.optional("KAGIVAULT_MAIL_TLS_MODE").as_deref() {
        None | Some("") | Some("starttls") => MailTlsMode::Starttls,
        Some("implicit") => MailTlsMode::Implicit,
        Some(_) => {
            return Err(ConfigError::new(
                "KAGIVAULT_MAIL_TLS_MODE",
                "must be 'starttls' or 'implicit'",
            ));
        }
    };
    Ok(Some(MailConfig {
        host,
        port,
        tls_mode,
        username,
        password: SecretVec::new(password.into_bytes()),
        from,
    }))
}

fn load_oidc(env: &Env<'_>, dev_mode: bool) -> Result<Option<OidcConfig>, ConfigError> {
    const PREFIX: &str = "KAGIVAULT_OIDC_";
    if !env.vars.keys().any(|key| key.starts_with(PREFIX)) {
        return Ok(None);
    }
    let issuer = Url::parse(&env.required("KAGIVAULT_OIDC_ISSUER")?)
        .map_err(|_| ConfigError::new("KAGIVAULT_OIDC_ISSUER", "is not a valid URL"))?;
    let https_or_loopback = issuer.scheme() == "https"
        || (dev_mode
            && issuer.scheme() == "http"
            && issuer.host_str().is_some_and(is_loopback_host));
    if !https_or_loopback {
        return Err(ConfigError::new(
            "KAGIVAULT_OIDC_ISSUER",
            "must use https, or http on loopback in dev mode",
        ));
    }
    let client_id = env.required("KAGIVAULT_OIDC_CLIENT_ID")?;
    let client_secret = env.required("KAGIVAULT_OIDC_CLIENT_SECRET")?;
    Ok(Some(OidcConfig {
        issuer,
        client_id,
        client_secret: SecretVec::new(client_secret.into_bytes()),
    }))
}
