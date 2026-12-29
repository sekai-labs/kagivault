//! Exact-origin parsing and matching for client autofill and origin binding.
//!
//! Enforces the TH-13 rules from `docs/threat-model.md`:
//! - exact-origin matching on scheme, canonical host (IDNA/punycode), and
//!   effective port;
//! - HTTPS only outside explicit development mode;
//! - no wildcard subdomains, regular expressions, or userinfo;
//! - punycode detection so non-ASCII hosts can be displayed with a warning.

use core::fmt;

use url::Url;

/// Policy controlling whether `http` origins are permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginPolicy {
    /// Production policy: only `https` origins are accepted.
    StrictHttps,
    /// Development policy: `http` is also accepted (still no userinfo/wildcards).
    AllowHttpInDev,
}

/// Failure to parse or validate an origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginError {
    /// The input could not be parsed as a URL.
    InvalidUrl,
    /// Wildcards, regex characters, or malformed host patterns are forbidden.
    WildcardOrPatternNotAllowed,
    /// Userinfo (`user@host` or `user:pass@host`) is forbidden.
    UserinfoNotAllowed,
    /// Only `https` (or `http` in development mode) is allowed.
    UnsupportedScheme,
    /// The URL had no valid host.
    MissingHost,
    /// The URL had no valid effective port.
    MissingPort,
}

impl fmt::Display for OriginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("invalid origin URL"),
            Self::WildcardOrPatternNotAllowed => {
                f.write_str("wildcards and patterns are not allowed in origins")
            }
            Self::UserinfoNotAllowed => f.write_str("userinfo is not allowed in origins"),
            Self::UnsupportedScheme => f.write_str("unsupported origin scheme"),
            Self::MissingHost => f.write_str("origin is missing a host"),
            Self::MissingPort => f.write_str("origin is missing an effective port"),
        }
    }
}

impl core::error::Error for OriginError {}

/// A canonicalized web origin (`scheme`, `host`, `port`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalOrigin {
    scheme: String,
    host: String,
    port: u16,
    is_punycode: bool,
}

impl CanonicalOrigin {
    /// Parses and canonicalizes an origin string under `policy`.
    ///
    /// Path, query, and fragment components are ignored when extracting an
    /// origin from a page URL, matching standard browser `Origin` semantics,
    /// while userinfo, wildcards, and disallowed schemes are rejected.
    pub fn parse(input: &str, policy: OriginPolicy) -> Result<Self, OriginError> {
        let trimmed = input.trim();
        if trimmed.contains('*') {
            return Err(OriginError::WildcardOrPatternNotAllowed);
        }

        let url = Url::parse(trimmed).map_err(|_| OriginError::InvalidUrl)?;

        if !url.username().is_empty() || url.password().is_some() {
            return Err(OriginError::UserinfoNotAllowed);
        }

        let scheme = url.scheme();
        match (scheme, policy) {
            ("https", _) => {}
            ("http", OriginPolicy::AllowHttpInDev) => {}
            _ => return Err(OriginError::UnsupportedScheme),
        }

        let host = url.host_str().ok_or(OriginError::MissingHost)?;
        if host.is_empty() {
            return Err(OriginError::MissingHost);
        }

        let port = url
            .port_or_known_default()
            .ok_or(OriginError::MissingPort)?;

        let canonical_host = host.to_ascii_lowercase();
        let is_punycode = canonical_host
            .split('.')
            .any(|label| label.starts_with("xn--"));

        Ok(Self {
            scheme: scheme.to_owned(),
            host: canonical_host,
            port,
            is_punycode,
        })
    }

    /// Returns the canonical scheme (`"https"` or `"http"`).
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Returns the canonical ASCII/punycode host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the effective port (443 for `https`, 80 for `http`, or explicit).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns `true` if any host label is punycode (`xn--...`), which UIs
    /// should display in punycode with an IDN warning.
    #[must_use]
    pub const fn is_punycode(&self) -> bool {
        self.is_punycode
    }

    /// Exact-origin comparison on scheme, canonical host, and effective port.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.host == other.host && self.port == other.port
    }
}

impl fmt::Display for CanonicalOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_default_port = (self.scheme == "https" && self.port == 443)
            || (self.scheme == "http" && self.port == 80);
        if is_default_port {
            write!(f, "{}://{}", self.scheme, self.host)
        } else {
            write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_exact_origins_with_effective_ports() {
        let a = CanonicalOrigin::parse(
            "https://Vault.Example.COM/login?next=/app",
            OriginPolicy::StrictHttps,
        )
        .unwrap();
        let b = CanonicalOrigin::parse("https://vault.example.com:443", OriginPolicy::StrictHttps)
            .unwrap();
        assert!(a.matches(&b));
        assert_eq!(a.to_string(), "https://vault.example.com");
        assert_eq!(a.port(), 443);

        let custom_port =
            CanonicalOrigin::parse("https://vault.example.com:8443", OriginPolicy::StrictHttps)
                .unwrap();
        assert!(!a.matches(&custom_port));
        assert_eq!(custom_port.to_string(), "https://vault.example.com:8443");
    }

    #[test]
    fn enforces_https_outside_dev_mode() {
        assert_eq!(
            CanonicalOrigin::parse("http://localhost:3000", OriginPolicy::StrictHttps),
            Err(OriginError::UnsupportedScheme)
        );
        let dev =
            CanonicalOrigin::parse("http://localhost:3000", OriginPolicy::AllowHttpInDev).unwrap();
        assert_eq!(dev.scheme(), "http");
        assert_eq!(dev.port(), 3000);
    }

    #[test]
    fn canonicalizes_idn_to_punycode_and_flags_it() {
        let unicode =
            CanonicalOrigin::parse("https://bücher.example", OriginPolicy::StrictHttps).unwrap();
        let puny =
            CanonicalOrigin::parse("https://xn--bcher-kva.example", OriginPolicy::StrictHttps)
                .unwrap();
        assert!(unicode.matches(&puny));
        assert_eq!(unicode.host(), "xn--bcher-kva.example");
        assert!(unicode.is_punycode());

        let ascii =
            CanonicalOrigin::parse("https://example.com", OriginPolicy::StrictHttps).unwrap();
        assert!(!ascii.is_punycode());
    }

    #[test]
    fn rejects_wildcards_userinfo_and_non_http_schemes() {
        for bad in [
            "https://*.example.com",
            "https://sub.*.example.com",
            "https://user@example.com",
            "https://user:pass@example.com",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "not-a-url",
        ] {
            assert!(
                CanonicalOrigin::parse(bad, OriginPolicy::AllowHttpInDev).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn rejects_subdomains_as_distinct_origins() {
        let root =
            CanonicalOrigin::parse("https://example.com", OriginPolicy::StrictHttps).unwrap();
        let sub =
            CanonicalOrigin::parse("https://app.example.com", OriginPolicy::StrictHttps).unwrap();
        assert!(!root.matches(&sub));
    }
}
