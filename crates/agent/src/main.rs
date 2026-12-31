//! `kagivault-agent` binary: certificate install/reload and ACME DNS-01.

use std::io::Read as _;
use std::path::PathBuf;

use kagivault_agent::{
    AcmeConfig, AgentError, CaEnrollConfig, CloudflareDns, enroll_once, install_files,
    issue_certificate, needs_renewal,
};

fn usage() -> ! {
    eprintln!(
        "usage:\n  kagivault-agent install --cert <file> --key <file> --cert-out <path> --key-out <path> [--reload-cmd <cmd>]\n  kagivault-agent acme --domains <a,b> --email <addr> --cert-out <path> --key-out <path> [--reload-cmd <cmd>] [--directory <url>] [--cloudflare-api-base <url>] [--acme-ca-cert <pem>] [--allow-production]\n  kagivault-agent enroll --ca-url <url> --profile <name> --sans <a,b> --cert-out <path> --key-out <path> [--ttl-secs <n>] [--reload-cmd <cmd>]\n  kagivault-agent daemon --ca-url <url> --profile <name> --sans <a,b> --cert-out <path> --key-out <path> [--ttl-secs <n>] [--interval-secs <n>] [--reload-cmd <cmd>]"
    );
    std::process::exit(2);
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn read_file(path: &str) -> Result<Vec<u8>, AgentError> {
    let mut file = std::fs::File::open(path).map_err(|_| AgentError::Io)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| AgentError::Io)?;
    Ok(bytes)
}

fn register_certificate(
    server: &str,
    org: &str,
    token: &str,
    domains: &[String],
    cert: &kagivault_agent::IssuedCertificate,
) -> Result<(), AgentError> {
    let url = format!(
        "{}/api/v1/orgs/{}/certificates",
        server.trim_end_matches('/'),
        org
    );
    let body = serde_json::json!({
        "organizationId": org,
        "name": domains.first().cloned().unwrap_or_else(|| "certificate".to_owned()),
        "domains": domains,
        "serial": cert.serial,
        "fingerprintSha256": cert.fingerprint_sha256,
        "issuer": cert.issuer,
        "pem": cert.cert_pem,
        "source": "acme",
        "notBefore": cert.not_before,
        "notAfter": cert.not_after,
    });
    let agent = ureq::Agent::new_with_defaults();
    agent
        .post(&url)
        .header("Authorization", format!("Bearer {token}"))
        .send_json(&body)
        .map_err(|_| AgentError::Io)?;
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        usage();
    };
    match command {
        "install" => {
            let Some(src_cert) = arg_value(&args, "--cert") else {
                usage()
            };
            let Some(src_key) = arg_value(&args, "--key") else {
                usage()
            };
            let Some(cert_out) = arg_value(&args, "--cert-out") else {
                usage()
            };
            let Some(key_out) = arg_value(&args, "--key-out") else {
                usage()
            };
            let reload = arg_value(&args, "--reload-cmd");
            let cert = read_file(&src_cert).unwrap_or_else(|_| std::process::exit(1));
            let key = read_file(&src_key).unwrap_or_else(|_| std::process::exit(1));
            if let Err(err) = install_files(
                &PathBuf::from(cert_out),
                &cert,
                &PathBuf::from(key_out),
                &key,
                reload.as_deref(),
            ) {
                eprintln!("kagivault-agent: {err}");
                std::process::exit(1);
            }
        }
        "acme" => {
            let Some(domains_arg) = arg_value(&args, "--domains") else {
                usage()
            };
            let Some(email) = arg_value(&args, "--email") else {
                usage()
            };
            let Some(cert_out) = arg_value(&args, "--cert-out") else {
                usage()
            };
            let Some(key_out) = arg_value(&args, "--key-out") else {
                usage()
            };
            let token = std::env::var("KAGIVAULT_ACME_CLOUDFLARE_TOKEN").unwrap_or_default();
            let zone = std::env::var("KAGIVAULT_ACME_CLOUDFLARE_ZONE_ID").unwrap_or_default();
            if token.trim().is_empty() || zone.trim().is_empty() {
                eprintln!("kagivault-agent: Cloudflare DNS credentials are required");
                std::process::exit(1);
            }
            let domains: Vec<String> = domains_arg
                .split(',')
                .map(|d| d.trim().to_owned())
                .filter(|d| !d.is_empty())
                .collect();
            let directory = arg_value(&args, "--directory")
                .unwrap_or_else(|| kagivault_agent::acme::LE_STAGING_DIRECTORY.to_owned());
            let config = AcmeConfig {
                directory_url: directory,
                contact_email: email,
                domains: domains.clone(),
                allow_production: args.iter().any(|a| a == "--allow-production"),
                dns_propagation_delay_secs: arg_value(&args, "--dns-delay")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                ca_cert_path: arg_value(&args, "--acme-ca-cert").map(PathBuf::from),
            };
            let mut dns = CloudflareDns::new(token, zone);
            if let Some(base) = arg_value(&args, "--cloudflare-api-base") {
                dns = dns.with_api_base(base);
            }
            let issued = match issue_certificate(&config, &dns).await {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("kagivault-agent: {err}");
                    std::process::exit(1);
                }
            };
            if let Err(err) = install_files(
                &PathBuf::from(&cert_out),
                issued.cert_pem.as_bytes(),
                &PathBuf::from(&key_out),
                issued.key_pem.as_bytes(),
                arg_value(&args, "--reload-cmd").as_deref(),
            ) {
                eprintln!("kagivault-agent: {err}");
                std::process::exit(1);
            }
            if let (Some(server), Some(org), Some(token_file)) = (
                arg_value(&args, "--server"),
                arg_value(&args, "--org"),
                arg_value(&args, "--token-file"),
            ) {
                let token = String::from_utf8(
                    read_file(&token_file).unwrap_or_else(|_| std::process::exit(1)),
                )
                .unwrap_or_default();
                if let Err(err) =
                    register_certificate(&server, &org, token.trim(), &domains, &issued)
                {
                    eprintln!("kagivault-agent: {err}");
                    std::process::exit(1);
                }
            }
        }
        "enroll" | "daemon" => {
            let is_daemon = command == "daemon";
            let Some(ca_url) = arg_value(&args, "--ca-url") else {
                usage()
            };
            let Some(profile) = arg_value(&args, "--profile") else {
                usage()
            };
            let Some(sans_arg) = arg_value(&args, "--sans") else {
                usage()
            };
            let Some(cert_out) = arg_value(&args, "--cert-out") else {
                usage()
            };
            let Some(key_out) = arg_value(&args, "--key-out") else {
                usage()
            };
            let token = std::env::var("KAGIVAULT_CA_TOKEN").unwrap_or_default();
            if token.trim().is_empty() {
                eprintln!("kagivault-agent: KAGIVAULT_CA_TOKEN is required");
                std::process::exit(1);
            }
            let sans: Vec<String> = sans_arg
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let cfg = CaEnrollConfig {
                ca_url,
                token: token.trim().to_owned(),
                profile,
                sans,
                ttl_secs: arg_value(&args, "--ttl-secs").and_then(|v| v.parse().ok()),
                cert_out: PathBuf::from(cert_out),
                key_out: PathBuf::from(key_out),
                reload_cmd: arg_value(&args, "--reload-cmd"),
            };
            if !is_daemon {
                if let Err(err) = enroll_once(&cfg) {
                    eprintln!("kagivault-agent: {err}");
                    std::process::exit(1);
                }
            } else {
                let interval_secs: u64 = arg_value(&args, "--interval-secs")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(3600);
                let mut interval =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                loop {
                    interval.tick().await;
                    if needs_renewal(&cfg.cert_out, kagivault_agent::ca_client::now_unix())
                        && let Err(err) = enroll_once(&cfg)
                    {
                        eprintln!("kagivault-agent renewal error: {err}");
                    }
                }
            }
        }
        _ => usage(),
    }
}
