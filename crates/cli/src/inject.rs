//! Local decryption and process secret injection for the Kagivault CLI.
//!
//! Decrypted secrets are injected into child process environments only—never
//! passed on argv, printed to stdout/stderr, or included in error messages.

use std::process::Command;

use kagivault_client::{ClientVaultError, decrypt_item};
use kagivault_protocol::PROTOCOL_VERSION;

/// Decrypts an item or secret envelope locally using its unwrapped key.
pub fn unlock_item(item_key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>, ClientVaultError> {
    let _ = (PROTOCOL_VERSION, kagivault_crypto::HEADER_LEN);
    decrypt_item(item_key, envelope)
}

/// Spawns `program` with `args` and injects decrypted `(key, value)` pairs
/// into the child process environment without logging or placing secrets on argv.
pub fn run_with_injected_secrets(
    program: &str,
    args: &[&str],
    secrets: &[(String, String)],
) -> Result<i32, std::io::Error> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in secrets {
        cmd.env(k, v);
    }
    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_rejects_corrupt_envelope() {
        assert!(unlock_item(&[0u8; 32], b"bad").is_err());
    }

    #[test]
    fn cli_injects_secrets_via_env_not_argv() {
        let code = run_with_injected_secrets(
            "sh",
            &["-c", "test \"$KAGIVAULT_TEST_VAR\" = \"injected\""],
            &[("KAGIVAULT_TEST_VAR".to_owned(), "injected".to_owned())],
        )
        .unwrap();
        assert_eq!(code, 0);
    }
}
