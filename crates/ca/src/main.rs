//! `kagivault-ca` binary: offline Root/Intermediate CA init and online CA server.

use std::path::PathBuf;
use std::sync::Arc;

use kagivault_ca::api::{CaState, ca_router};
use kagivault_ca::config::CaConfig;
use kagivault_ca::init::{init_intermediate_ca, init_root_ca};
use kagivault_ca::signer::CaSigner;
use kagivault_ca::store::CaStore;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  kagivault-ca init-root --out-dir <dir> [--cn <name>] [--days <n>]\n  kagivault-ca init-intermediate --root-cert <crt> --root-key <key> --out-dir <dir> [--cn <name>] [--days <n>]\n  kagivault-ca serve"
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init-root") => {
            let out_dir = PathBuf::from(arg_value(&args, "--out-dir").unwrap_or_else(|| usage()));
            let cn = arg_value(&args, "--cn").unwrap_or_else(|| "Kagivault Root CA".to_owned());
            let days: i64 = arg_value(&args, "--days")
                .and_then(|v| v.parse().ok())
                .unwrap_or(3650);
            init_root_ca(&out_dir, &cn, days)?;
            println!("initialized root CA in {}", out_dir.display());
            Ok(())
        }
        Some("init-intermediate") => {
            let root_cert =
                PathBuf::from(arg_value(&args, "--root-cert").unwrap_or_else(|| usage()));
            let root_key = PathBuf::from(arg_value(&args, "--root-key").unwrap_or_else(|| usage()));
            let out_dir = PathBuf::from(arg_value(&args, "--out-dir").unwrap_or_else(|| usage()));
            let cn =
                arg_value(&args, "--cn").unwrap_or_else(|| "Kagivault Intermediate CA".to_owned());
            let days: i64 = arg_value(&args, "--days")
                .and_then(|v| v.parse().ok())
                .unwrap_or(730);
            init_intermediate_ca(&root_cert, &root_key, &out_dir, &cn, days)?;
            println!("initialized intermediate CA in {}", out_dir.display());
            Ok(())
        }
        None | Some("serve") => {
            let cfg = CaConfig::from_env()?;
            let signer = Arc::new(CaSigner::load(
                &cfg.root_cert_path,
                &cfg.intermediate_cert_path,
                &cfg.intermediate_key_path,
            )?);
            let store = CaStore::connect_and_migrate(&cfg.db_url).await?;
            let state = CaState {
                signer,
                store,
                provisioners: Arc::new(cfg.provisioners),
            };
            let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
            eprintln!("kagivault-ca listening on {}", cfg.bind_addr);
            axum::serve(listener, ca_router(state))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
            Ok(())
        }
        Some(_) => usage(),
    }
}
