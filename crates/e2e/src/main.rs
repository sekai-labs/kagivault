//! End-to-end server/CLI flow against a real Kagivault server process and
//! SQLite database. Never prints or logs plaintext secret material.

mod http;
mod server;
mod users;

use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use kagivault_client::{create_signed_grant, encrypt_item, wrap_key};
use kagivault_crypto::asymmetric::signing_public_key;
use kagivault_crypto::{AgreementKeyPair, GrantBinding, KeyId, ObjectId, Purpose, ScopeId};
use serde_json::{Value, json};

use crate::http::{Http, Result};
use crate::server::Server;
use crate::users::{b64, hex, login, register, run_cli};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |name: &str| -> Result<String> {
        args.windows(2)
            .find(|w| w[0] == name)
            .map(|w| w[1].clone())
            .ok_or_else(|| format!("missing {name}"))
    };
    let server_bin = PathBuf::from(get("--server-bin")?);
    let cli_bin = PathBuf::from(get("--cli-bin")?);
    let work_dir = PathBuf::from(get("--work-dir")?);
    let secret =
        std::env::var("KAGIVAULT_E2E_SECRET").map_err(|_| "KAGIVAULT_E2E_SECRET required")?;
    if secret.len() < 12 {
        return Err("KAGIVAULT_E2E_SECRET must be a long canary value".into());
    }
    std::fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;
    let http_log = work_dir.join("http.log");
    let _ = std::fs::remove_file(&http_log);

    let mut server = Server::new(&server_bin, &work_dir)?;
    server.wait_ready()?;
    let http = Http::new(server.base.clone(), &http_log);

    // Register, restart, and log in again.
    let (owner_id, owner_salt, owner_secret, owner_keys) =
        register(&http, "owner@example.test", b"Correct Horse Owner!")?;
    let owner_password: &[u8] = b"Correct Horse Owner!";
    server.restart(&server_bin, owner_id)?;
    let http = Http::new(server.base.clone(), &http_log);
    let (owner_token, _) = login(
        &http,
        "owner@example.test",
        owner_password,
        owner_salt,
        owner_secret,
    )?;

    // Organization, invitation, sharing, offboarding.
    let (status, org) = http.post(
        "/api/v1/orgs",
        Some(&owner_token),
        &[],
        &json!({"name":"Acme E2E"}),
    )?;
    if status != 200 {
        return Err(format!("create org status {status}"));
    }
    let org_id = org
        .get("id")
        .and_then(Value::as_str)
        .ok_or("missing org id")?
        .to_owned();
    let (status, invite) = http.post(
        &format!("/api/v1/orgs/{org_id}/invitations"),
        Some(&owner_token),
        &[],
        &json!({"email":"bob@example.test","role":"member"}),
    )?;
    if status != 200 {
        return Err(format!("invite status {status}"));
    }
    let invite_token = invite
        .get("invitationToken")
        .and_then(Value::as_str)
        .ok_or("missing invite token")?;
    let (bob_id, bob_salt, bob_secret, bob_keys) =
        register(&http, "bob@example.test", b"Correct Horse Bob!!")?;
    server.verify_email(&server_bin, bob_id)?;
    let (bob_token, _) = login(
        &http,
        "bob@example.test",
        b"Correct Horse Bob!!",
        bob_salt,
        bob_secret,
    )?;
    let (status, _) = http.post(
        "/api/v1/orgs/invitations/accept",
        Some(&bob_token),
        &[],
        &json!({"email":"bob@example.test","invitationToken":invite_token}),
    )?;
    if status != 204 {
        return Err(format!("accept invite status {status}"));
    }
    let (status, members) = http.get(
        &format!("/api/v1/orgs/{org_id}/members"),
        Some(&owner_token),
    )?;
    if status != 200 || !members.to_string().contains(&bob_id.to_string()) {
        return Err("bob missing from members after accepting invite".into());
    }

    let mut rng = rand::rng();
    let collection_key = [0x51u8; 32];
    let collection_meta = encrypt_item(
        &mut rng,
        &collection_key,
        KeyId::from_bytes([0x11; 16]),
        ScopeId::from_bytes([0x22; 16]),
        ObjectId::from_bytes([0x33; 16]),
        1,
        b"E2E Collection",
    )
    .map_err(|e| e.to_string())?;
    let (status, col) = http.post(
        "/api/v1/collections",
        Some(&owner_token),
        &[],
        &json!({"organizationId":org_id,"encryptedMetadata":b64(&collection_meta),"travelSafe":true}),
    )?;
    if status != 200 {
        return Err(format!("create collection status {status}"));
    }
    let collection_id = col.as_str().ok_or("missing collection id")?.to_owned();
    let (status, _) = http.post(
        &format!("/api/v1/collections/{collection_id}/access"),
        Some(&owner_token),
        &[],
        &json!({"accountId":bob_id,"canWrite":false}),
    )?;
    if status != 204 {
        return Err(format!("collection access status {status}"));
    }
    let binding = GrantBinding {
        purpose: Purpose::KeyGrant,
        scope_id: ScopeId::from_bytes(
            *uuid::Uuid::parse_str(&org_id)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        ),
        object_id: ObjectId::from_bytes(
            *uuid::Uuid::parse_str(&collection_id)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        ),
        key_id: KeyId::from_bytes([0x44; 16]),
        recipient_public_key: bob_keys.agreement_public,
        key_version: 1,
    };
    let (grant_payload, grant_sig) = create_signed_grant(
        &mut rng,
        &binding,
        &collection_key,
        owner_id.as_bytes(),
        &owner_keys.signing_seed,
    )
    .map_err(|e| e.to_string())?;
    let (status, _) = http.post(
        &format!("/api/v1/collections/{collection_id}/grants"),
        Some(&owner_token),
        &[],
        &json!({
            "recipientAccountId":bob_id,
            "keyVersion":1,
            "payload":b64(&grant_payload),
            "signature":b64(&grant_sig),
        }),
    )?;
    if status != 200 {
        return Err(format!("upload collection grant status {status}"));
    }
    // Owner also holds a key grant so offboarding Bob leaves a remaining holder.
    let owner_binding = GrantBinding {
        recipient_public_key: owner_keys.agreement_public,
        ..binding
    };
    let (owner_payload, owner_sig) = create_signed_grant(
        &mut rng,
        &owner_binding,
        &collection_key,
        owner_id.as_bytes(),
        &owner_keys.signing_seed,
    )
    .map_err(|e| e.to_string())?;
    let (status, _) = http.post(
        &format!("/api/v1/collections/{collection_id}/grants"),
        Some(&owner_token),
        &[],
        &json!({
            "recipientAccountId":owner_id,
            "keyVersion":1,
            "payload":b64(&owner_payload),
            "signature":b64(&owner_sig),
        }),
    )?;
    if status != 200 {
        return Err(format!("upload owner collection grant status {status}"));
    }
    let (status, _) = http.post(
        &format!("/api/v1/orgs/{org_id}/offboard"),
        Some(&owner_token),
        &[],
        &json!({"accountId":bob_id,"email":"bob@example.test"}),
    )?;
    if status != 204 {
        return Err(format!("offboard status {status}"));
    }
    let (bob_status, _) = http.get(&format!("/api/v1/orgs/{org_id}/audit"), Some(&bob_token))?;
    if bob_status != 401 && bob_status != 403 {
        return Err(format!("offboarded bob still has access: {bob_status}"));
    }
    let (status, audit) = http.get(&format!("/api/v1/orgs/{org_id}/audit"), Some(&owner_token))?;
    if status != 200 || !audit.to_string().contains("organization.member_offboarded") {
        return Err("offboard audit event missing".into());
    }

    // Secrets project/environment/versions/rollback.
    let (status, project) = http.post(
        "/api/v1/secrets/projects",
        Some(&owner_token),
        &[],
        &json!({"organizationId":org_id,"name":"api"}),
    )?;
    if status != 200 {
        return Err(format!("create project status {status}"));
    }
    let project_id = project.as_str().ok_or("missing project id")?.to_owned();
    let (status, env_id_val) = http.post(
        &format!("/api/v1/secrets/projects/{project_id}/environments"),
        Some(&owner_token),
        &[],
        &json!({"name":"prod"}),
    )?;
    if status != 200 {
        return Err(format!("create env status {status}"));
    }
    let env_id = env_id_val.as_str().ok_or("missing env id")?.to_owned();
    let env_uuid = uuid::Uuid::parse_str(&env_id).map_err(|e| e.to_string())?;
    let env_key = [0x66u8; 32];
    let v1_key = [0x71u8; 32];
    let v2_key = [0x72u8; 32];
    let v1_envelope = encrypt_item(
        &mut rng,
        &v1_key,
        KeyId::from_bytes([0x81; 16]),
        ScopeId::from_bytes([0x82; 16]),
        ObjectId::from_bytes([0x83; 16]),
        1,
        secret.as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let v1_wrap = wrap_key(
        &mut rng,
        &env_key,
        Purpose::KeyWrap,
        KeyId::from_bytes([0x84; 16]),
        ScopeId::from_bytes([0x85; 16]),
        ObjectId::from_bytes(*env_uuid.as_bytes()),
        1,
        &v1_key,
    )
    .map_err(|e| e.to_string())?;
    let (status, pub1) = http.post(
        &format!("/api/v1/secrets/environments/{env_id}/items"),
        Some(&owner_token),
        &[],
        &json!({"name":"DB_PASS","envelope":b64(&v1_envelope),"wrappedVersionKey":b64(&v1_wrap)}),
    )?;
    if status != 200 {
        return Err(format!("publish v1 status {status}"));
    }
    let secret_id = pub1
        .get("secretId")
        .and_then(Value::as_str)
        .ok_or("missing secretId")?
        .to_owned();
    let v2_envelope = encrypt_item(
        &mut rng,
        &v2_key,
        KeyId::from_bytes([0x86; 16]),
        ScopeId::from_bytes([0x87; 16]),
        ObjectId::from_bytes([0x88; 16]),
        1,
        format!("{secret}-wrong").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let v2_wrap = wrap_key(
        &mut rng,
        &env_key,
        Purpose::KeyWrap,
        KeyId::from_bytes([0x89; 16]),
        ScopeId::from_bytes([0x8a; 16]),
        ObjectId::from_bytes(*env_uuid.as_bytes()),
        2,
        &v2_key,
    )
    .map_err(|e| e.to_string())?;
    let (status, _) = http.post(
        &format!("/api/v1/secrets/environments/{env_id}/items"),
        Some(&owner_token),
        &[],
        &json!({"name":"DB_PASS","envelope":b64(&v2_envelope),"wrappedVersionKey":b64(&v2_wrap)}),
    )?;
    if status != 200 {
        return Err(format!("publish v2 status {status}"));
    }
    let (status, _) = http.post(
        &format!("/api/v1/secrets/items/{secret_id}/rollback"),
        Some(&owner_token),
        &[],
        &json!({"targetVersion":1}),
    )?;
    if status != 204 {
        return Err(format!("rollback status {status}"));
    }
    let (status, summary) = http.get(
        &format!("/api/v1/secrets/environments/{env_id}/items"),
        Some(&owner_token),
    )?;
    if status != 200 || !summary.to_string().contains("\"currentVersion\":1") {
        return Err("rollback did not restore version 1".into());
    }

    // Machine identity, scoped token, grant, CLI injection, expiry, revocation.
    let machine_secret = [0x91u8; 32];
    let machine_public = AgreementKeyPair::from_secret(machine_secret).public_key();
    let machine_signing_seed = [0x92u8; 32];
    let machine_signing_public = signing_public_key(&machine_signing_seed);
    let (status, machine_id_val) = http.post(
        &format!("/api/v1/orgs/{org_id}/machines"),
        Some(&owner_token),
        &[],
        &json!({
            "organizationId":org_id,
            "name":"ci-runner",
            "scopes":["read_secrets"],
            "agreementPublicKey":b64(&machine_public),
            "signingPublicKey":b64(&machine_signing_public),
        }),
    )?;
    if status != 200 {
        return Err(format!("create machine status {status}"));
    }
    let machine_id = machine_id_val
        .as_str()
        .ok_or("missing machine id")?
        .to_owned();
    let machine_binding = GrantBinding {
        purpose: Purpose::KeyGrant,
        scope_id: ScopeId::from_bytes(
            *uuid::Uuid::parse_str(&org_id)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        ),
        object_id: ObjectId::from_bytes(*env_uuid.as_bytes()),
        key_id: KeyId::from_bytes([0x93; 16]),
        recipient_public_key: machine_public,
        key_version: 1,
    };
    let (machine_payload, machine_sig) = create_signed_grant(
        &mut rng,
        &machine_binding,
        &env_key,
        owner_id.as_bytes(),
        &owner_keys.signing_seed,
    )
    .map_err(|e| e.to_string())?;
    let (status, _) = http.post(
        &format!("/api/v1/secrets/environments/{env_id}/grants"),
        Some(&owner_token),
        &[],
        &json!({
            "machineIdentityId":machine_id,
            "payload":b64(&machine_payload),
            "signature":b64(&machine_sig),
            "ttlSeconds":3600,
        }),
    )?;
    if status != 200 {
        return Err(format!("machine grant status {status}"));
    }
    let (status, tok_resp) = http.post(
        &format!("/api/v1/machines/{machine_id}/tokens"),
        Some(&owner_token),
        &[],
        &json!({"ttlSeconds":3600}),
    )?;
    if status != 200 {
        return Err(format!("issue machine token status {status}"));
    }
    let machine_token = tok_resp
        .get("bearerToken")
        .and_then(Value::as_str)
        .ok_or("missing machine token")?
        .to_owned();
    let signer_hex = hex(&owner_keys.signing_public);
    let machine_key_hex = hex(&machine_secret);
    let (code, out) = run_cli(
        &cli_bin,
        &server.base,
        &env_id,
        &signer_hex,
        &machine_token,
        &machine_key_hex,
    )?;
    if code != 0 || out != secret {
        return Err("CLI did not decrypt and inject the rolled-back secret".into());
    }

    // Expired token.
    let (status, short_tok) = http.post(
        &format!("/api/v1/machines/{machine_id}/tokens"),
        Some(&owner_token),
        &[],
        &json!({"ttlSeconds":1}),
    )?;
    if status != 200 {
        return Err(format!("issue short token status {status}"));
    }
    let short_token = short_tok
        .get("bearerToken")
        .and_then(Value::as_str)
        .ok_or("missing short token")?
        .to_owned();
    std::thread::sleep(Duration::from_secs(2));
    let (code, out) = run_cli(
        &cli_bin,
        &server.base,
        &env_id,
        &signer_hex,
        &short_token,
        &machine_key_hex,
    )?;
    if code == 0 || out.contains(&secret) {
        return Err("expired machine token was accepted".into());
    }

    // Revoked token.
    let (status, rev_tok) = http.post(
        &format!("/api/v1/machines/{machine_id}/tokens"),
        Some(&owner_token),
        &[],
        &json!({"ttlSeconds":3600}),
    )?;
    if status != 200 {
        return Err(format!("issue revocable token status {status}"));
    }
    let rev_token = rev_tok
        .get("bearerToken")
        .and_then(Value::as_str)
        .ok_or("missing rev token")?
        .to_owned();
    let status = http.delete(
        &format!("/api/v1/machines/{machine_id}/tokens"),
        Some(&owner_token),
    )?;
    if status != 204 {
        return Err(format!("revoke machine token status {status}"));
    }
    let (code, out) = run_cli(
        &cli_bin,
        &server.base,
        &env_id,
        &signer_hex,
        &rev_token,
        &machine_key_hex,
    )?;
    if code == 0 || out.contains(&secret) {
        return Err("revoked machine token was accepted".into());
    }

    // Offboarded bob can no longer read org data.
    if args.iter().any(|a| a == "--hold") {
        use std::io::BufRead as _;
        println!("E2E READY {}", server.base);
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
    }
    println!("E2E OK (port {})", server.port);
    Ok(())
}
