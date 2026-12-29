//! Runtime, clock, entropy, mailer, rate-limiter, and filesystem blob-store ports.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use kagivault_application::ports::{
    BlobStorePort, Clock, Entropy, EntropyError, IdGenerator, MailerError, MailerPort,
    RateLimiterPort, StoreError,
};
use kagivault_domain::{Seconds, Timestamp};
use rand::TryRng;
use rand::rngs::SysRng;
use uuid::Uuid;

/// Wall clock backed by `std::time::SystemTime`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        Timestamp::from_secs(secs)
    }
}

/// OS CSPRNG backed by `rand::rngs::SysRng`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, out: &mut [u8]) -> Result<(), EntropyError> {
        SysRng
            .try_fill_bytes(out)
            .map_err(|_| EntropyError::Unavailable)
    }
}

/// UUIDv7 generator using the OS CSPRNG and wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct UuidV7Generator;

impl IdGenerator for UuidV7Generator {
    fn next_uuid(&self) -> Uuid {
        Uuid::now_v7()
    }
}

/// In-memory / test sink mailer. Records no secret payloads.
#[derive(Debug, Default)]
pub struct SinkMailer {
    sent: Mutex<Vec<String>>,
}

impl SinkMailer {
    /// Returns the recorded non-secret event summaries.
    #[must_use]
    pub fn sent_summaries(&self) -> Vec<String> {
        self.sent.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl MailerPort for SinkMailer {
    async fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(format!("verification:{to}"));
        }
        eprintln!("[dev mail] verification for {to}: {token}");
        Ok(())
    }

    async fn send_invitation(&self, to: &str, token: &str) -> Result<(), MailerError> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(format!("invitation:{to}"));
        }
        eprintln!("[dev mail] invitation for {to}: {token}");
        Ok(())
    }

    async fn send_security_notice(&self, to: &str, event_summary: &str) -> Result<(), MailerError> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(format!("notice:{to}:{event_summary}"));
        }
        Ok(())
    }
}

/// In-memory sliding-window rate limiter.
#[derive(Debug, Default)]
pub struct InMemoryRateLimiter {
    windows: Mutex<HashMap<String, (Timestamp, u32)>>,
}

#[async_trait]
impl RateLimiterPort for InMemoryRateLimiter {
    async fn check_and_record(
        &self,
        key: &str,
        limit: u32,
        window: Seconds,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let mut guard = self.windows.lock().map_err(|_| StoreError::Unavailable)?;
        let entry = guard.entry(key.to_owned()).or_insert((now, 0));
        let expired = entry.0.checked_add(window).is_none_or(|end| now >= end);
        if expired {
            *entry = (now, 1);
            return Ok(true);
        }
        if entry.1 >= limit {
            return Ok(false);
        }
        entry.1 = entry.1.saturating_add(1);
        Ok(true)
    }
}

/// Local filesystem `BlobStorePort` storing opaque encrypted attachment chunks.
#[derive(Clone, Debug)]
pub struct LocalFsBlobStore {
    root: PathBuf,
}

impl LocalFsBlobStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn safe_path(&self, blob_key: &str) -> Result<PathBuf, StoreError> {
        // Reject path traversal or absolute segments before touching disk.
        if blob_key.is_empty() || blob_key.contains("..") || blob_key.starts_with('/') {
            return Err(StoreError::Corrupt);
        }
        Ok(self.root.join(blob_key))
    }
}

#[async_trait]
impl BlobStorePort for LocalFsBlobStore {
    async fn put_chunk(
        &self,
        blob_key: &str,
        _sequence: u64,
        data: &[u8],
    ) -> Result<(), StoreError> {
        use std::io::Write;
        let path = self.safe_path(blob_key)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| StoreError::Unavailable)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| StoreError::Unavailable)?;
        file.write_all(data).map_err(|_| StoreError::Unavailable)
    }

    async fn get_blob(&self, blob_key: &str) -> Result<Vec<u8>, StoreError> {
        let path = self.safe_path(blob_key)?;
        std::fs::read(path).map_err(|_| StoreError::Unavailable)
    }

    async fn delete_blob(&self, blob_key: &str) -> Result<(), StoreError> {
        let path = self.safe_path(blob_key)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError::Unavailable),
        }
    }
}
