//! Intermediate CA signer and CRL builder.

use std::fs;
use std::path::Path;

use rcgen::{
    CertificateRevocationListParams, CertificateSigningRequestParams, IsCa, Issuer, KeyIdMethod,
    KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams, SerialNumber,
};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

use crate::config::ProvisionerRule;
use crate::error::CaError;
use crate::policy::{CertProfile, validate_csr_against_policy};

/// Signed leaf certificate output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCertificate {
    pub cert_pem: String,
    pub chain_pem: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub issuer: String,
    pub subject: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// Online Intermediate CA signer. Never holds `root_ca.key`.
pub struct CaSigner {
    issuer: Issuer<'static, KeyPair>,
    root_cert_pem: String,
    intermediate_cert_pem: String,
    intermediate_cn: String,
    root_not_after: i64,
    intermediate_not_after: i64,
}

impl core::fmt::Debug for CaSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CaSigner")
            .field("intermediate_cn", &self.intermediate_cn)
            .field("root_not_after", &self.root_not_after)
            .field("intermediate_not_after", &self.intermediate_not_after)
            .finish()
    }
}

fn parse_cert_dates_and_cn(pem_str: &str) -> Result<(i64, String), CaError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem_str.as_bytes())
        .map_err(|_| CaError::Crypto("invalid certificate PEM"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents)
        .map_err(|_| CaError::Crypto("invalid X.509 certificate"))?;
    let not_after = cert.validity().not_after.timestamp();
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|v| v.as_str().ok())
        .unwrap_or("Kagivault Intermediate CA")
        .to_owned();
    Ok((not_after, cn))
}

impl CaSigner {
    /// Loads the public root cert and intermediate cert/key pair from disk.
    pub fn load(
        root_cert_path: &Path,
        intermediate_cert_path: &Path,
        intermediate_key_path: &Path,
    ) -> Result<Self, CaError> {
        let root_cert_pem =
            fs::read_to_string(root_cert_path).map_err(|_| CaError::Io("cannot read root cert"))?;
        let intermediate_cert_pem = fs::read_to_string(intermediate_cert_path)
            .map_err(|_| CaError::Io("cannot read intermediate cert"))?;
        let intermediate_key_pem = fs::read_to_string(intermediate_key_path)
            .map_err(|_| CaError::Io("cannot read intermediate key"))?;

        let (root_not_after, _) = parse_cert_dates_and_cn(&root_cert_pem)?;
        let (intermediate_not_after, intermediate_cn) =
            parse_cert_dates_and_cn(&intermediate_cert_pem)?;

        let key = KeyPair::from_pem(&intermediate_key_pem)
            .map_err(|_| CaError::Crypto("invalid intermediate key PEM"))?;
        let issuer = Issuer::from_ca_cert_pem(&intermediate_cert_pem, key)
            .map_err(|_| CaError::Crypto("invalid intermediate cert PEM"))?;

        Ok(Self {
            issuer,
            root_cert_pem,
            intermediate_cert_pem,
            intermediate_cn,
            root_not_after,
            intermediate_not_after,
        })
    }

    #[must_use]
    pub fn root_cert_pem(&self) -> &str {
        &self.root_cert_pem
    }

    #[must_use]
    pub fn root_not_after(&self) -> i64 {
        self.root_not_after
    }

    #[must_use]
    pub fn intermediate_not_after(&self) -> i64 {
        self.intermediate_not_after
    }

    /// Validates a CSR against `rule` and signs a leaf certificate.
    pub fn sign_csr(
        &self,
        csr_pem: &str,
        profile: CertProfile,
        requested_ttl_secs: Option<u64>,
        rule: &ProvisionerRule,
    ) -> Result<SignedCertificate, CaError> {
        let (sans, ttl_secs) =
            validate_csr_against_policy(csr_pem, profile, requested_ttl_secs, rule)?;

        let mut csr_params = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|_| CaError::Crypto("failed to parse CSR"))?;

        let now = OffsetDateTime::now_utc();
        let max_ca_end = OffsetDateTime::from_unix_timestamp(self.intermediate_not_after)
            .map_err(|_| CaError::Crypto("invalid intermediate expiry"))?;
        if now >= max_ca_end {
            return Err(CaError::Crypto("intermediate CA is expired"));
        }

        let requested_end = now + Duration::seconds(ttl_secs.cast_signed());
        let not_after = if requested_end > max_ca_end {
            max_ca_end
        } else {
            requested_end
        };
        let not_before = now - Duration::minutes(1);

        let serial_bytes = *uuid::Uuid::now_v7().as_bytes();
        let mut serial_u8 = serial_bytes;
        serial_u8[0] &= 0x7F; // positive ASN.1 integer
        serial_u8[0] |= 0x01;
        let serial_hex = hex_encode(&serial_u8);

        csr_params.params.is_ca = IsCa::NoCa;
        csr_params.params.serial_number = Some(SerialNumber::from_slice(&serial_u8));
        csr_params.params.not_before = not_before;
        csr_params.params.not_after = not_after;
        csr_params.params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        csr_params.params.extended_key_usages = profile.extended_key_usages();

        let cert = csr_params
            .signed_by(&self.issuer)
            .map_err(|_| CaError::Crypto("failed to sign leaf certificate"))?;

        let cert_pem = cert.pem();
        let chain_pem = format!("{cert_pem}{}", self.intermediate_cert_pem);
        let fingerprint_sha256 = hex_encode(&Sha256::digest(cert.der().as_ref()));
        let subject = if sans.is_empty() {
            profile.as_str().to_owned()
        } else {
            sans.join(",")
        };

        Ok(SignedCertificate {
            cert_pem,
            chain_pem,
            serial_hex,
            fingerprint_sha256,
            issuer: self.intermediate_cn.clone(),
            subject,
            not_before: not_before.unix_timestamp(),
            not_after: not_after.unix_timestamp(),
        })
    }

    /// Generates a signed PEM Certificate Revocation List (CRL) for revoked serials.
    pub fn build_crl(&self, revoked: &[(String, i64)]) -> Result<String, CaError> {
        let now = OffsetDateTime::now_utc();
        let mut revoked_certs = Vec::with_capacity(revoked.len());
        for (serial_hex, revoked_at) in revoked {
            let bytes = hex_decode(serial_hex)?;
            let ts = OffsetDateTime::from_unix_timestamp(*revoked_at)
                .map_err(|_| CaError::Crypto("invalid revocation timestamp"))?;
            revoked_certs.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&bytes),
                revocation_time: ts,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            });
        }
        let params = CertificateRevocationListParams {
            this_update: now,
            next_update: now + Duration::days(1),
            crl_number: SerialNumber::from(now.unix_timestamp().unsigned_abs()),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let crl = params
            .signed_by(&self.issuer)
            .map_err(|_| CaError::Crypto("failed to sign CRL"))?;
        crl.pem()
            .map_err(|_| CaError::Crypto("failed to encode CRL PEM"))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, CaError> {
    if !hex.len().is_multiple_of(2) {
        return Err(CaError::Crypto("invalid serial hex length"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks(2) {
        let s = core::str::from_utf8(chunk).map_err(|_| CaError::Crypto("invalid hex"))?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| CaError::Crypto("invalid hex"))?);
    }
    Ok(out)
}
