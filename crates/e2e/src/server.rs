//! Server process lifecycle helper for E2E tests.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::http::Result;

fn web_assets_dir() -> PathBuf {
    std::env::var("KAGIVAULT_WEB_ASSETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("web-assets")
        })
}

pub(crate) struct Server {
    child: Child,
    pub(crate) base: String,
    dir: PathBuf,
    pub(crate) port: u16,
}

impl Server {
    pub(crate) fn new(server_bin: &Path, work_dir: &Path) -> Result<Self> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        drop(listener);
        let base = format!("http://127.0.0.1:{port}");
        let dir = work_dir.to_path_buf();
        let opaque_path = dir.join("opaque_setup.json");
        if !opaque_path.exists() {
            let status = Command::new(server_bin)
                .arg("init-opaque-setup")
                .arg(&opaque_path)
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() {
                return Err("init-opaque-setup failed".into());
            }
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("server.log"))
            .map_err(|e| e.to_string())?;
        let log_err = log.try_clone().map_err(|e| e.to_string())?;
        let db_path = dir.join("kagivault.db");
        let attachment_dir = dir.join("attachments");
        let _ = std::fs::create_dir_all(&attachment_dir);
        let child = Command::new(server_bin)
            .arg("serve")
            .env("KAGIVAULT_DEV_MODE", "true")
            .env("KAGIVAULT_PUBLIC_ORIGIN", &base)
            .env(
                "KAGIVAULT_DATABASE_URL",
                format!("sqlite://{}", db_path.display()),
            )
            .env("KAGIVAULT_BIND_ADDR", format!("127.0.0.1:{port}"))
            .env("KAGIVAULT_SESSION_IDLE_TTL", "1800")
            .env("KAGIVAULT_SESSION_ABSOLUTE_TTL", "86400")
            .env(
                "KAGIVAULT_SERVER_KEY_ID",
                "00112233445566778899aabbccddeeff",
            )
            .env(
                "KAGIVAULT_SERVER_MASTER_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            )
            .env("KAGIVAULT_OPAQUE_SETUP_FILE", &opaque_path)
            .env("KAGIVAULT_ATTACHMENT_DIR", &attachment_dir)
            .env("KAGIVAULT_ATTACHMENT_QUOTA_BYTES", "1048576")
            .env("KAGIVAULT_INVITE_ONLY", "false")
            .env("KAGIVAULT_WEB_ASSETS_DIR", web_assets_dir())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("spawn server: {e}"))?;
        Ok(Self {
            child,
            base,
            dir,
            port,
        })
    }

    fn base_command(&self, bin: &Path, subcommand: &str) -> Command {
        let db_path = self.dir.join("kagivault.db");
        let attachment_dir = self.dir.join("attachments");
        let opaque_path = self.dir.join("opaque_setup.json");
        let mut cmd = Command::new(bin);
        cmd.arg(subcommand)
            .env("KAGIVAULT_DEV_MODE", "true")
            .env("KAGIVAULT_PUBLIC_ORIGIN", &self.base)
            .env(
                "KAGIVAULT_DATABASE_URL",
                format!("sqlite://{}", db_path.display()),
            )
            .env("KAGIVAULT_BIND_ADDR", format!("127.0.0.1:{}", self.port))
            .env("KAGIVAULT_SESSION_IDLE_TTL", "1800")
            .env("KAGIVAULT_SESSION_ABSOLUTE_TTL", "86400")
            .env(
                "KAGIVAULT_SERVER_KEY_ID",
                "00112233445566778899aabbccddeeff",
            )
            .env(
                "KAGIVAULT_SERVER_MASTER_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            )
            .env("KAGIVAULT_OPAQUE_SETUP_FILE", &opaque_path)
            .env("KAGIVAULT_ATTACHMENT_DIR", &attachment_dir)
            .env("KAGIVAULT_ATTACHMENT_QUOTA_BYTES", "1048576")
            .env("KAGIVAULT_INVITE_ONLY", "false")
            .env("KAGIVAULT_WEB_ASSETS_DIR", web_assets_dir());
        cmd
    }

    pub(crate) fn verify_email(&self, server_bin: &Path, account_id: uuid::Uuid) -> Result<()> {
        let status = self
            .base_command(server_bin, "verify-email")
            .arg(account_id.to_string())
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("verify-email failed for {account_id}"));
        }
        Ok(())
    }

    pub(crate) fn wait_ready(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(format!("server exited early with {status}"));
            }
            if let Ok(resp) = self.http_simple_get("/api/v1/version")
                && resp.status() == 200
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("server did not become ready".into())
    }

    fn http_simple_get(
        &self,
        path: &str,
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        self.http_client()
            .get(&format!("{}{path}", self.base))
            .call()
    }

    fn http_client(&self) -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .into()
    }

    fn stop(&mut self) {
        let pid = self.child.id().to_string();
        let _ = Command::new("kill").args(["-TERM", &pid]).status();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub(crate) fn restart(&mut self, server_bin: &Path, verify_account: uuid::Uuid) -> Result<()> {
        self.stop();
        self.verify_email(server_bin, verify_account)?;
        let mut next = Self::new(server_bin, &self.dir)?;
        next.wait_ready()?;
        *self = next;
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}
