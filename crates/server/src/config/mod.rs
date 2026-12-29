//! Fail-closed startup configuration.

mod loader;
#[cfg(test)]
mod tests;

pub use loader::{Config, ConfigError, MailConfig, MailTlsMode};
