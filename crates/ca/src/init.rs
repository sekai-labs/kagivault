//! Offline Root CA and Intermediate CA initialization commands.
//!
//! `root_ca.key` is generated offline and must NEVER be placed in the runtime
//! `kagivault-ca` container.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};

use crate::error::CaError;

fn write_file_strict(path: &Path, contents: &[u8], mode: u32) -> Result<(), CaError> {
    if path.exists() {
        return Err(CaError::AlreadyExists(
            "refusing to overwrite existing CA file",
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| CaError::Io("cannot create output directory"))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| CaError::Io("cannot create CA output file"))?;
    file.write_all(contents)
        .map_err(|_| CaError::Io("cannot write CA output file"))?;
    let _ = mode;
    Ok(())
}

/// Generates an offline Root CA certificate and private key.
pub fn init_root_ca(out_dir: &Path, common_name: &str, validity_days: i64) -> Result<(), CaError> {
    if validity_days <= 0 {
        return Err(CaError::Config("validity_days must be positive"));
    }
    let key = KeyPair::generate().map_err(|_| CaError::Crypto("failed to generate root key"))?;
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(validity_days);

    let cert = params
        .self_signed(&key)
        .map_err(|_| CaError::Crypto("failed to self-sign root CA"))?;

    write_file_strict(&out_dir.join("root_ca.crt"), cert.pem().as_bytes(), 0o644)?;
    write_file_strict(
        &out_dir.join("root_ca.key"),
        key.serialize_pem().as_bytes(),
        0o600,
    )?;
    Ok(())
}

/// Signs an Intermediate CA certificate using the offline Root CA.
pub fn init_intermediate_ca(
    root_cert_path: &Path,
    root_key_path: &Path,
    out_dir: &Path,
    common_name: &str,
    validity_days: i64,
) -> Result<(), CaError> {
    if validity_days <= 0 {
        return Err(CaError::Config("validity_days must be positive"));
    }
    let root_cert_pem =
        fs::read_to_string(root_cert_path).map_err(|_| CaError::Io("cannot read root cert"))?;
    let root_key_pem =
        fs::read_to_string(root_key_path).map_err(|_| CaError::Io("cannot read root key"))?;
    let root_key =
        KeyPair::from_pem(&root_key_pem).map_err(|_| CaError::Crypto("invalid root key PEM"))?;
    let root_issuer = Issuer::from_ca_cert_pem(&root_cert_pem, root_key)
        .map_err(|_| CaError::Crypto("invalid root cert PEM"))?;

    let inter_key =
        KeyPair::generate().map_err(|_| CaError::Crypto("failed to generate intermediate key"))?;
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::CodeSigning,
    ];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(validity_days);

    let inter_cert = params
        .signed_by(&inter_key, &root_issuer)
        .map_err(|_| CaError::Crypto("failed to sign intermediate CA"))?;

    write_file_strict(
        &out_dir.join("intermediate_ca.crt"),
        inter_cert.pem().as_bytes(),
        0o644,
    )?;
    write_file_strict(
        &out_dir.join("intermediate_ca.key"),
        inter_key.serialize_pem().as_bytes(),
        0o600,
    )?;
    Ok(())
}
