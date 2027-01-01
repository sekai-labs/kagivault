//! Unit tests for server startup configuration validation.

use std::collections::BTreeMap;
use std::fs;

use super::*;

fn base() -> BTreeMap<String, String> {
    let dir = tempfile::tempdir().unwrap();
    // The directory must outlive validation; leak a path for the test.
    let path = dir.keep();
    let mut map = BTreeMap::new();
    map.insert(
        "KAGIVAULT_PUBLIC_ORIGIN".into(),
        "https://vault.example.com".into(),
    );
    map.insert(
        "KAGIVAULT_DATABASE_URL".into(),
        "postgres://user:pass@db.example.com/kagivault".into(),
    );
    map.insert("KAGIVAULT_BIND_ADDR".into(), "127.0.0.1:8080".into());
    map.insert("KAGIVAULT_SESSION_IDLE_TTL".into(), "1800".into());
    map.insert("KAGIVAULT_SESSION_ABSOLUTE_TTL".into(), "86400".into());
    map.insert(
        "KAGIVAULT_SERVER_KEY_ID".into(),
        "00112233445566778899aabbccddeeff".into(),
    );
    map.insert(
        "KAGIVAULT_SERVER_MASTER_KEY".into(),
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
    );
    map.insert(
        "KAGIVAULT_OPAQUE_SETUP_FILE".into(),
        path.join("opaque.setup").to_string_lossy().into_owned(),
    );
    map.insert(
        "KAGIVAULT_ATTACHMENT_DIR".into(),
        path.to_string_lossy().into_owned(),
    );
    map.insert("KAGIVAULT_ATTACHMENT_QUOTA_BYTES".into(), "1048576".into());
    map
}

#[test]
fn valid_production_configuration() {
    let config = Config::from_map(&base()).unwrap();
    assert_eq!(config.public_origin.as_str(), "https://vault.example.com/");
    assert!(config.invite_only);
    assert!(!config.dev_mode);
    assert_eq!(
        config.database_url(),
        "postgres://user:pass@db.example.com/kagivault"
    );
    assert!(config.mail.is_none() && config.oidc.is_none());
    assert_eq!(config.server_key_id[0], 0x00);
    assert_eq!(config.server_key_id[15], 0xff);
}

#[test]
fn missing_required_setting_names_the_setting() {
    let mut map = base();
    map.remove("KAGIVAULT_DATABASE_URL");
    let error = Config::from_map(&map).unwrap_err();
    assert_eq!(error.setting(), "KAGIVAULT_DATABASE_URL");
    assert!(!error.to_string().contains("postgres"));

    let mut map = base();
    map.remove("KAGIVAULT_OPAQUE_SETUP_FILE");
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_OPAQUE_SETUP_FILE"
    );
}

#[test]
fn https_is_required_outside_dev_mode() {
    let mut map = base();
    map.insert(
        "KAGIVAULT_PUBLIC_ORIGIN".into(),
        "http://vault.example.com".into(),
    );
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_PUBLIC_ORIGIN"
    );
}

#[test]
fn dev_mode_requires_loopback_origin() {
    let mut map = base();
    map.insert("KAGIVAULT_DEV_MODE".into(), "true".into());
    map.insert(
        "KAGIVAULT_PUBLIC_ORIGIN".into(),
        "http://vault.example.com".into(),
    );
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_DEV_MODE"
    );

    map.insert(
        "KAGIVAULT_PUBLIC_ORIGIN".into(),
        "http://127.0.0.1:8080".into(),
    );
    let config = Config::from_map(&map).unwrap();
    assert!(config.dev_mode);
}

#[test]
fn origin_rejects_credentials_and_paths() {
    for bad in [
        "https://user:pass@vault.example.com",
        "https://vault.example.com/prefix",
        "https://vault.example.com/?q=1",
        "ftp://vault.example.com",
    ] {
        let mut map = base();
        map.insert("KAGIVAULT_PUBLIC_ORIGIN".into(), bad.into());
        assert_eq!(
            Config::from_map(&map).unwrap_err().setting(),
            "KAGIVAULT_PUBLIC_ORIGIN",
            "{bad}"
        );
    }
}

#[test]
fn invite_only_can_be_disabled_only_in_dev_mode() {
    let mut map = base();
    map.insert("KAGIVAULT_INVITE_ONLY".into(), "false".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_INVITE_ONLY"
    );

    map.insert("KAGIVAULT_DEV_MODE".into(), "true".into());
    map.insert(
        "KAGIVAULT_PUBLIC_ORIGIN".into(),
        "http://localhost:8080".into(),
    );
    let config = Config::from_map(&map).unwrap();
    assert!(!config.invite_only);
}

#[test]
fn ttl_bounds_and_ordering_are_enforced() {
    let mut map = base();
    map.insert("KAGIVAULT_SESSION_IDLE_TTL".into(), "0".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_SESSION_IDLE_TTL"
    );

    let mut map = base();
    map.insert("KAGIVAULT_SESSION_IDLE_TTL".into(), "7200".into());
    map.insert("KAGIVAULT_SESSION_ABSOLUTE_TTL".into(), "3600".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_SESSION_IDLE_TTL"
    );

    let mut map = base();
    map.insert("KAGIVAULT_SESSION_IDLE_TTL".into(), "90000".into());
    map.insert("KAGIVAULT_SESSION_ABSOLUTE_TTL".into(), "200000".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_SESSION_IDLE_TTL"
    );

    let mut map = base();
    map.insert("KAGIVAULT_SESSION_ABSOLUTE_TTL".into(), "60".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_SESSION_ABSOLUTE_TTL"
    );
}

#[test]
fn trusted_proxies_are_validated_and_default_empty() {
    let config = Config::from_map(&base()).unwrap();
    assert!(config.trusted_proxies.is_empty());

    let mut map = base();
    map.insert(
        "KAGIVAULT_TRUSTED_PROXIES".into(),
        "10.0.0.0/8, 192.168.1.0/24".into(),
    );
    let config = Config::from_map(&map).unwrap();
    assert_eq!(config.trusted_proxies.len(), 2);

    map.insert("KAGIVAULT_TRUSTED_PROXIES".into(), "not-a-cidr".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_TRUSTED_PROXIES"
    );
}

#[test]
fn database_scheme_is_restricted() {
    for bad in [
        "redis://localhost",
        "file:///tmp/db",
        "https://db.example.com",
    ] {
        let mut map = base();
        map.insert("KAGIVAULT_DATABASE_URL".into(), bad.into());
        assert_eq!(
            Config::from_map(&map).unwrap_err().setting(),
            "KAGIVAULT_DATABASE_URL"
        );
    }
    for good in [
        "postgresql://localhost/db",
        "mysql://root@localhost/db",
        "sqlite:///tmp/db.sqlite",
    ] {
        let mut map = base();
        map.insert("KAGIVAULT_DATABASE_URL".into(), good.into());
        assert!(Config::from_map(&map).is_ok(), "{good}");
    }
}

#[test]
fn master_key_file_and_inline_are_mutually_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key.hex");
    fs::write(&file, "a".repeat(64)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut map = base();
    map.insert(
        "KAGIVAULT_SERVER_MASTER_KEY_FILE".into(),
        file.to_string_lossy().into_owned(),
    );
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_SERVER_MASTER_KEY"
    );

    map.remove("KAGIVAULT_SERVER_MASTER_KEY");
    let config = Config::from_map(&map).unwrap();
    assert_eq!(config.server_master_key(), &[0xAA; 32]);

    map.insert("KAGIVAULT_SERVER_KEY_ID".into(), "zz".repeat(16));
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_SERVER_KEY_ID"
    );
}

#[test]
fn debug_output_never_contains_secrets() {
    let mut map = base();
    map.insert("KAGIVAULT_MAIL_HOST".into(), "smtp.example.com".into());
    map.insert("KAGIVAULT_MAIL_PORT".into(), "587".into());
    map.insert("KAGIVAULT_MAIL_USERNAME".into(), "mailer".into());
    map.insert("KAGIVAULT_MAIL_PASSWORD".into(), "smtp-secret".into());
    map.insert("KAGIVAULT_MAIL_FROM".into(), "noreply@example.com".into());
    assert_eq!(
        Config::from_map(&map).unwrap().mail.unwrap().tls_mode,
        MailTlsMode::Starttls
    );
    map.insert("KAGIVAULT_MAIL_TLS_MODE".into(), "implicit".into());
    assert_eq!(
        Config::from_map(&map).unwrap().mail.unwrap().tls_mode,
        MailTlsMode::Implicit
    );
    map.insert("KAGIVAULT_MAIL_TLS_MODE".into(), "plaintext".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_MAIL_TLS_MODE"
    );
    map.insert("KAGIVAULT_MAIL_TLS_MODE".into(), "starttls".into());
    map.insert(
        "KAGIVAULT_OIDC_ISSUER".into(),
        "https://idp.example.com".into(),
    );
    map.insert("KAGIVAULT_OIDC_CLIENT_ID".into(), "kagivault".into());
    map.insert("KAGIVAULT_OIDC_CLIENT_SECRET".into(), "oidc-secret".into());

    let config = Config::from_map(&map).unwrap();
    let text = format!("{config:?}");
    for secret in [
        "pass@db",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        "smtp-secret",
        "oidc-secret",
    ] {
        assert!(!text.contains(secret), "leaked {secret}");
    }
    assert!(text.contains("redacted"));
}

#[test]
fn invalid_attachment_dir_and_quota_are_rejected() {
    let mut map = base();
    map.insert(
        "KAGIVAULT_ATTACHMENT_DIR".into(),
        "/nonexistent/kagivault-test-dir".into(),
    );
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_ATTACHMENT_DIR"
    );

    let mut map = base();
    map.insert("KAGIVAULT_ATTACHMENT_QUOTA_BYTES".into(), "0".into());
    assert_eq!(
        Config::from_map(&map).unwrap_err().setting(),
        "KAGIVAULT_ATTACHMENT_QUOTA_BYTES"
    );
}
