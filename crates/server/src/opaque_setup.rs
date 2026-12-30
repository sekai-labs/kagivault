//! Durable OPAQUE server setup secret handling.
//!
//! The setup is generated only by the explicit `init-opaque-setup` operator
//! command and stored outside the database and source tree. Startup loads and
//! validates it, failing closed when it is missing, too permissive, or invalid.

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use zeroize::Zeroize;

use crate::ports::CryptoOpaqueServer;

/// Upper bound on a serialized OPAQUE server setup file.
const MAX_SETUP_BYTES: u64 = 4096;

/// Errors from initializing or loading the OPAQUE server setup file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpaqueSetupError {
    /// The setup file does not exist.
    Missing,
    /// Initialization refused to overwrite an existing file.
    AlreadyExists,
    /// The setup file is readable by group or other users.
    PermissionsTooBroad,
    /// The setup file is empty, too large, or not a valid serialized setup.
    Invalid,
    /// The file could not be read or written.
    Io,
    /// Generating a fresh setup failed.
    Crypto,
}

impl fmt::Display for OpaqueSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("OPAQUE setup file is missing"),
            Self::AlreadyExists => f.write_str("OPAQUE setup file already exists"),
            Self::PermissionsTooBroad => {
                f.write_str("OPAQUE setup file must not be accessible by group or other users")
            }
            Self::Invalid => f.write_str("OPAQUE setup file is invalid"),
            Self::Io => f.write_str("OPAQUE setup file cannot be read or written"),
            Self::Crypto => f.write_str("OPAQUE server setup generation failed"),
        }
    }
}

impl core::error::Error for OpaqueSetupError {}

/// Generates and persists a new OPAQUE server setup at `path`.
///
/// Refuses to overwrite an existing file. On Unix the file is created with
/// owner-only permissions (`0600`).
pub fn init_opaque_setup(path: &Path) -> Result<(), OpaqueSetupError> {
    if path.as_os_str().is_empty() {
        return Err(OpaqueSetupError::Invalid);
    }
    let server = CryptoOpaqueServer::generate().map_err(|_| OpaqueSetupError::Crypto)?;
    let mut bytes = server.serialize();

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bytes.zeroize();
            return Err(OpaqueSetupError::AlreadyExists);
        }
        Err(_) => {
            bytes.zeroize();
            return Err(OpaqueSetupError::Io);
        }
    };
    let write_result = file.write_all(&bytes).and_then(|()| file.sync_all());
    bytes.zeroize();
    drop(file);
    if write_result.is_err() {
        let _ = fs::remove_file(path);
        return Err(OpaqueSetupError::Io);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_err() {
            let _ = fs::remove_file(path);
            return Err(OpaqueSetupError::Io);
        }
    }
    Ok(())
}

/// Loads and validates a persisted OPAQUE server setup from `path`.
///
/// Fails closed when the file is missing, readable by group or other users,
/// empty, oversized, or not a valid serialized setup.
pub fn load_opaque_setup(path: &Path) -> Result<CryptoOpaqueServer, OpaqueSetupError> {
    let metadata = fs::metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            OpaqueSetupError::Missing
        } else {
            OpaqueSetupError::Io
        }
    })?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_SETUP_BYTES {
        return Err(OpaqueSetupError::Invalid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(OpaqueSetupError::PermissionsTooBroad);
        }
    }
    let mut bytes = fs::read(path).map_err(|_| OpaqueSetupError::Io)?;
    let loaded = CryptoOpaqueServer::deserialize(&bytes).map_err(|_| OpaqueSetupError::Invalid);
    bytes.zeroize();
    loaded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_load_round_trips_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("opaque.setup");
        init_opaque_setup(&path).unwrap();
        assert_eq!(
            init_opaque_setup(&path).unwrap_err(),
            OpaqueSetupError::AlreadyExists
        );
        let first = load_opaque_setup(&path).unwrap().serialize();
        assert!(!first.is_empty());

        // Loading twice yields the same persisted setup.
        let second = load_opaque_setup(&path).unwrap().serialize();
        assert_eq!(first, second);
    }

    #[test]
    fn missing_and_invalid_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.setup");
        assert_eq!(
            load_opaque_setup(&missing).unwrap_err(),
            OpaqueSetupError::Missing
        );

        let invalid = dir.path().join("invalid.setup");
        fs::write(&invalid, b"not-an-opaque-setup").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&invalid, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            load_opaque_setup(&invalid).unwrap_err(),
            OpaqueSetupError::Invalid
        );
    }

    #[cfg(unix)]
    #[test]
    fn group_or_world_readable_setup_is_rejected() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("opaque.setup");
        init_opaque_setup(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            load_opaque_setup(&path).unwrap_err(),
            OpaqueSetupError::PermissionsTooBroad
        );
    }
}
