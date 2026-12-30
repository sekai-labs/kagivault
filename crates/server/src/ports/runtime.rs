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
use tokio::io::AsyncWriteExt as _;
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

#[derive(Debug)]
struct RateWindow {
    expires_at: Timestamp,
    count: u32,
}

/// In-memory fixed-window rate limiter with expiry and a bounded key table.
///
/// The table holds at most `max_keys` entries. Reaching the cap prunes expired
/// windows; if every remaining window is still active, requests for new keys
/// fail closed rather than evicting an active window (which would reset its
/// limit). Limits are per process and reset on restart.
#[derive(Debug)]
pub struct InMemoryRateLimiter {
    windows: Mutex<HashMap<String, RateWindow>>,
    max_keys: usize,
}

impl InMemoryRateLimiter {
    /// Default maximum number of tracked client keys.
    pub const DEFAULT_MAX_KEYS: usize = 100_000;

    /// Creates a limiter that tracks at most `max_keys` keys.
    #[must_use]
    pub fn new(max_keys: usize) -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
            max_keys: max_keys.max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked_keys(&self) -> usize {
        self.windows.lock().map(|guard| guard.len()).unwrap_or(0)
    }
}

impl Default for InMemoryRateLimiter {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_KEYS)
    }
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
        if limit == 0 {
            return Ok(false);
        }
        let expires_at = now.checked_add(window).ok_or(StoreError::Unavailable)?;
        let mut guard = self.windows.lock().map_err(|_| StoreError::Unavailable)?;

        if let Some(entry) = guard.get_mut(key) {
            if now < entry.expires_at {
                if entry.count >= limit {
                    return Ok(false);
                }
                entry.count = entry.count.saturating_add(1);
                return Ok(true);
            }
            entry.expires_at = expires_at;
            entry.count = 1;
            return Ok(true);
        }

        if guard.len() >= self.max_keys {
            guard.retain(|_, entry| now < entry.expires_at);
            if guard.len() >= self.max_keys {
                // Never evict a live window: that would reset an attacker's or
                // a victim's active counter. Fail closed until a window expires.
                return Ok(false);
            }
        }
        guard.insert(
            key.to_owned(),
            RateWindow {
                expires_at,
                count: 1,
            },
        );
        Ok(true)
    }
}

/// Local filesystem `BlobStorePort` storing opaque encrypted attachment chunks.
///
/// Each attachment is a directory named by `blob_key`. Chunks are stored as
/// `<sequence>` files and replaced atomically on retry, so replaying a chunk
/// never duplicates bytes. `get_blob` concatenates chunks in sequence order.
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
        if blob_key.is_empty()
            || blob_key.contains("..")
            || blob_key.starts_with('/')
            || blob_key.contains('\\')
        {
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
        sequence: u64,
        data: &[u8],
    ) -> Result<(), StoreError> {
        let dir = self.safe_path(blob_key)?;
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        let final_path = dir.join(sequence.to_string());
        let tmp_path = dir.join(format!(".{sequence}.{}.tmp", Uuid::now_v7()));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        let write_result = async {
            file.write_all(data).await?;
            file.sync_all().await
        }
        .await;
        drop(file);
        if write_result.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(StoreError::Unavailable);
        }
        if tokio::fs::rename(&tmp_path, &final_path).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }

    async fn get_blob(&self, blob_key: &str) -> Result<Vec<u8>, StoreError> {
        let dir = self.safe_path(blob_key)?;
        let metadata = tokio::fs::metadata(&dir)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        if metadata.is_file() {
            // Backward-compatible read of flat blobs written before chunked storage.
            return tokio::fs::read(&dir)
                .await
                .map_err(|_| StoreError::Unavailable);
        }
        let mut entries = tokio::fs::read_dir(&dir)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        let mut chunks: Vec<(u64, PathBuf)> = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|_| StoreError::Unavailable)?
        {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Ok(sequence) = name.parse::<u64>() {
                chunks.push((sequence, entry.path()));
            }
        }
        if chunks.is_empty() {
            return Err(StoreError::Unavailable);
        }
        chunks.sort_by_key(|(sequence, _)| *sequence);
        let mut out = Vec::new();
        for (_, path) in chunks {
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|_| StoreError::Unavailable)?;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    async fn delete_blob(&self, blob_key: &str) -> Result<(), StoreError> {
        let path = self.safe_path(blob_key)?;
        let metadata = match tokio::fs::metadata(&path).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(StoreError::Unavailable),
        };
        let result = if metadata.is_dir() {
            tokio::fs::remove_dir_all(&path).await
        } else {
            tokio::fs::remove_file(&path).await
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError::Unavailable),
        }
    }
}
