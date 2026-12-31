//! Atomic certificate/key file installation with rollback on failure or
//! reload failure. Private key files are never world-readable.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Agent error (redacted; never includes key or certificate contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentError {
    Config,
    Io,
    ReloadFailed(i32),
    DnsProvider,
    Acme,
    CertificateParse,
    Forbidden,
}

impl core::fmt::Display for AgentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Config => f.write_str("agent configuration is invalid"),
            Self::Io => f.write_str("agent file operation failed"),
            Self::ReloadFailed(code) => write!(f, "reload command failed with exit code {code}"),
            Self::DnsProvider => f.write_str("DNS provider request failed"),
            Self::Acme => f.write_str("ACME issuance failed"),
            Self::CertificateParse => f.write_str("certificate parsing failed"),
            Self::Forbidden => f.write_str("operation is disabled by policy"),
        }
    }
}

impl core::error::Error for AgentError {}

fn sync_parent(path: &Path) -> Result<(), AgentError> {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let handle = fs::File::open(dir).map_err(|_| AgentError::Io)?;
        handle.sync_all().map_err(|_| AgentError::Io)?;
    }
    Ok(())
}

/// Writes `data` to `path` via a same-directory temp file + fsync + rename.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<(), AgentError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(AgentError::Config)?;
    let tmp: PathBuf = parent.join(format!(".{file_name}.{}.tmp", uuid_like()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    let mut file = options.open(&tmp).map_err(|_| AgentError::Io)?;
    let result = (|| -> Result<(), AgentError> {
        file.write_all(data).map_err(|_| AgentError::Io)?;
        file.sync_all().map_err(|_| AgentError::Io)?;
        Ok(())
    })();
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(AgentError::Io);
        }
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(AgentError::Io);
    }
    sync_parent(path)?;
    Ok(())
}

fn uuid_like() -> u128 {
    // Temp file uniqueness; not used for security-sensitive material names.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    now ^ (pid << 64) ^ (now.wrapping_mul(0x9E37_79B9))
}

/// Installs a certificate and private key atomically, then runs the reload
/// command. On any write failure or failed reload the previous files are
/// restored (or new files removed when no previous version existed).
pub fn install_files(
    cert_path: &Path,
    cert_pem: &[u8],
    key_path: &Path,
    key_pem: &[u8],
    reload_command: Option<&str>,
) -> Result<(), AgentError> {
    let previous_cert = fs::read(cert_path).ok();
    let previous_key = fs::read(key_path).ok();

    let restore = |prev_cert: &Option<Vec<u8>>, prev_key: &Option<Vec<u8>>| {
        match prev_cert {
            Some(bytes) => {
                let _ = atomic_write(cert_path, bytes, 0o644);
            }
            None => {
                let _ = fs::remove_file(cert_path);
            }
        }
        match prev_key {
            Some(bytes) => {
                let _ = atomic_write(key_path, bytes, 0o600);
            }
            None => {
                let _ = fs::remove_file(key_path);
            }
        }
    };

    if let Err(err) = atomic_write(cert_path, cert_pem, 0o644) {
        restore(&previous_cert, &previous_key);
        return Err(err);
    }
    if let Err(err) = atomic_write(key_path, key_pem, 0o600) {
        restore(&previous_cert, &previous_key);
        return Err(err);
    }

    if let Some(command) = reload_command
        && !command.trim().is_empty()
    {
        let status = Command::new("sh").arg("-c").arg(command).status();
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => {
                restore(&previous_cert, &previous_key);
                return Err(AgentError::ReloadFailed(status.code().unwrap_or(1)));
            }
            Err(_) => {
                restore(&previous_cert, &previous_key);
                return Err(AgentError::ReloadFailed(127));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_atomically_with_private_key_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("tls.key");
        atomic_write(&key, b"secret-key-bytes", 0o600).unwrap();
        assert_eq!(fs::read(&key).unwrap(), b"secret-key-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn failed_reload_restores_previous_certificate_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("tls.crt");
        let key = dir.path().join("tls.key");
        install_files(&cert, b"old-cert", &key, b"old-key", None).unwrap();
        let err = install_files(&cert, b"new-cert", &key, b"new-key", Some("exit 7")).unwrap_err();
        assert_eq!(err, AgentError::ReloadFailed(7));
        assert_eq!(fs::read(&cert).unwrap(), b"old-cert");
        assert_eq!(fs::read(&key).unwrap(), b"old-key");
    }

    #[test]
    fn partial_write_failure_does_not_leave_new_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("tls.crt");
        let bad_key = dir.path().join("missing-dir").join("tls.key");
        install_files(
            &cert,
            b"old-cert",
            &dir.path().join("tls.key"),
            b"old-key",
            None,
        )
        .unwrap();
        let err = install_files(&cert, b"new-cert", &bad_key, b"new-key", None).unwrap_err();
        assert_eq!(err, AgentError::Io);
        assert_eq!(fs::read(&cert).unwrap(), b"old-cert");
        assert!(!bad_key.exists());
    }
}
