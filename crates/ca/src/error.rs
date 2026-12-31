//! Redacted error types for `kagivault-ca`.

use core::fmt;

/// CA operation error. Messages never include private keys or tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaError {
    Config(&'static str),
    Io(&'static str),
    Permission(&'static str),
    AlreadyExists(&'static str),
    Crypto(&'static str),
    Policy(&'static str),
    Unauthorized,
    NotFound,
    Store(&'static str),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "configuration error: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Permission(msg) => write!(f, "permission error: {msg}"),
            Self::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::Policy(msg) => write!(f, "policy rejected request: {msg}"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::NotFound => f.write_str("not found"),
            Self::Store(msg) => write!(f, "store error: {msg}"),
        }
    }
}

impl core::error::Error for CaError {}
