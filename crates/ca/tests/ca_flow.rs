//! Integration tests for `kagivault-ca`: offline init, policy enforcement,
//! signing, revocation, CRL generation, and fail-closed key permissions.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use kagivault_ca::api::{CaState, ca_router};
use kagivault_ca::config::{CaConfig, ProvisionerRule};
use kagivault_ca::init::{init_intermediate_ca, init_root_ca};
use kagivault_ca::policy::CertProfile;
use kagivault_ca::signer::CaSigner;
use kagivault_ca::store::CaStore;
use rcgen::{CertificateParams, KeyPair};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

fn sha256_hex(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[tokio::test]
async fn offline_init_sign_policy_revoke_and_crl_work() {
    let dir = TempDir::new().unwrap();
    let root_dir = dir.path().join("root");
    let inter_dir = dir.path().join("inter");

    init_root_ca(&root_dir, "Kagivault Test Root CA", 3650).unwrap();
    init_intermediate_ca(
        &root_dir.join("root_ca.crt"),
        &root_dir.join("root_ca.key"),
        &inter_dir,
        "Kagivault Test Intermediate CA",
        730,
    )
    .unwrap();

    // Refuses overwrite
    assert!(init_root_ca(&root_dir, "Dup", 10).is_err());

    // Simulate runtime container directory containing ONLY root_ca.crt + intermediate_ca.*
    let runtime_dir = dir.path().join("runtime");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::copy(
        root_dir.join("root_ca.crt"),
        runtime_dir.join("root_ca.crt"),
    )
    .unwrap();
    fs::copy(
        inter_dir.join("intermediate_ca.crt"),
        runtime_dir.join("intermediate_ca.crt"),
    )
    .unwrap();
    fs::copy(
        inter_dir.join("intermediate_ca.key"),
        runtime_dir.join("intermediate_ca.key"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            runtime_dir.join("intermediate_ca.key"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    assert!(!runtime_dir.join("root_ca.key").exists());

    let token = "provisioner-secret-token";
    let rule = ProvisionerRule {
        id: "billing-svc".to_owned(),
        token_sha256_hex: sha256_hex(token),
        allowed_profiles: vec![CertProfile::MtlsWorkload, CertProfile::TlsServer],
        allowed_sans: vec!["*.internal.local".to_owned(), "billing.svc".to_owned()],
        max_ttl_secs: 86_400,
        can_revoke: true,
    };

    let signer = Arc::new(
        CaSigner::load(
            &runtime_dir.join("root_ca.crt"),
            &runtime_dir.join("intermediate_ca.crt"),
            &runtime_dir.join("intermediate_ca.key"),
        )
        .unwrap(),
    );
    let db_path = runtime_dir.join("ca.db");
    let store = CaStore::connect_and_migrate(&format!("sqlite://{}?mode=rwc", db_path.display()))
        .await
        .unwrap();

    let state = CaState {
        signer,
        store,
        provisioners: Arc::new(vec![rule]),
    };
    let app = ca_router(state);

    // Build a valid CSR for billing.internal.local
    let leaf_key = KeyPair::generate().unwrap();
    let csr = CertificateParams::new(vec!["billing.internal.local".to_owned()])
        .unwrap()
        .serialize_request(&leaf_key)
        .unwrap();
    let csr_pem = csr.pem().unwrap();

    // Unauthorized request fails
    let unauth_resp = tower_call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sign")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "csrPem": csr_pem,
                    "profile": "mtls_workload"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // Authorized sign succeeds
    let sign_resp = tower_call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sign")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(
                serde_json::json!({
                    "csrPem": csr_pem,
                    "profile": "mtls_workload",
                    "ttlSecs": 3600
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(sign_resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(sign_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let signed_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let serial = signed_json["serial"].as_str().unwrap().to_owned();
    assert!(
        signed_json["certPem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );

    // Disallowed SAN is rejected
    let bad_csr = CertificateParams::new(vec!["evil.example.com".to_owned()])
        .unwrap()
        .serialize_request(&leaf_key)
        .unwrap()
        .pem()
        .unwrap();
    let bad_resp = tower_call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sign")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(
                serde_json::json!({
                    "csrPem": bad_csr,
                    "profile": "mtls_workload"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Revoke and fetch CRL
    let rev_resp = tower_call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/revoke")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(
                serde_json::json!({ "serial": serial }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(rev_resp.status(), StatusCode::NO_CONTENT);

    let crl_resp = tower_call(
        &app,
        Request::builder()
            .method("GET")
            .uri("/v1/crl.pem")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(crl_resp.status(), StatusCode::OK);
    let crl_bytes = axum::body::to_bytes(crl_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let crl_pem = String::from_utf8(crl_bytes.to_vec()).unwrap();
    assert!(crl_pem.contains("BEGIN X509 CRL"));
}

#[test]
fn config_rejects_world_readable_intermediate_key() {
    let dir = TempDir::new().unwrap();
    let root_crt = dir.path().join("root.crt");
    let inter_crt = dir.path().join("inter.crt");
    let inter_key = dir.path().join("inter.key");
    let prov = dir.path().join("prov.json");
    fs::write(&root_crt, "crt").unwrap();
    fs::write(&inter_crt, "crt").unwrap();
    fs::write(&inter_key, "key").unwrap();
    fs::write(&prov, "[]").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&inter_key, fs::Permissions::from_mode(0o644)).unwrap();
        let mut vars = BTreeMap::new();
        vars.insert(
            "KAGIVAULT_CA_ROOT_CERT_FILE".to_owned(),
            root_crt.display().to_string(),
        );
        vars.insert(
            "KAGIVAULT_CA_INTERMEDIATE_CERT_FILE".to_owned(),
            inter_crt.display().to_string(),
        );
        vars.insert(
            "KAGIVAULT_CA_INTERMEDIATE_KEY_FILE".to_owned(),
            inter_key.display().to_string(),
        );
        vars.insert(
            "KAGIVAULT_CA_DB_URL".to_owned(),
            "sqlite://:memory:".to_owned(),
        );
        vars.insert(
            "KAGIVAULT_CA_PROVISIONER_CONFIG".to_owned(),
            prov.display().to_string(),
        );
        assert!(CaConfig::from_map(&vars).is_err());
    }
}

async fn tower_call(app: &axum::Router, req: Request<Body>) -> axum::response::Response {
    use axum::Router;
    let svc: Router = app.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, svc).await.unwrap();
    });

    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
    let client = req_http(
        addr,
        parts.method,
        parts.uri.to_string(),
        parts.headers,
        bytes,
    )
    .await;
    handle.abort();
    client
}

async fn req_http(
    addr: std::net::SocketAddr,
    method: axum::http::Method,
    uri: String,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut raw = format!("{method} {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in &headers {
        raw.push_str(&format!("{}: {}\r\n", k.as_str(), v.to_str().unwrap()));
    }
    raw.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(raw.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    let (head, rest) = text.split_once("\r\n\r\n").unwrap();
    let status_code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    axum::response::Response::builder()
        .status(status_code)
        .body(Body::from(rest.to_owned()))
        .unwrap()
}
