//! Certificate inventory DTOs (public certificate metadata only).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateSourceDto {
    Acme,
    Imported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddCertificateRequest {
    pub organization_id: Uuid,
    pub name: String,
    pub domains: Vec<String>,
    pub serial: String,
    pub fingerprint_sha256: String,
    pub issuer: String,
    pub pem: String,
    pub source: CertificateSourceDto,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateDto {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub domains: Vec<String>,
    pub serial: String,
    pub fingerprint_sha256: String,
    pub issuer: String,
    pub pem: String,
    pub source: CertificateSourceDto,
    pub not_before: i64,
    pub not_after: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateListResponse {
    pub certificates: Vec<CertificateDto>,
    /// Opaque cursor for the next page.
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateAlertDto {
    pub certificate: CertificateDto,
    pub status: String,
    pub seconds_until_expiry: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateAlertsResponse {
    pub alerts: Vec<CertificateAlertDto>,
    /// Opaque cursor for the next page.
    pub next_cursor: Option<String>,
}
