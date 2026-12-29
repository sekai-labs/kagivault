//! Time and lifetime value objects.
//!
//! The domain never reads a clock; callers pass [`Timestamp`] values that come
//! from the application's `Clock` port.

use core::fmt;

/// Whole seconds since the Unix epoch, UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The Unix epoch.
    pub const EPOCH: Self = Self(0);

    /// Builds a timestamp from seconds since the epoch.
    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs)
    }

    /// Returns seconds since the epoch.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0
    }

    /// Adds a lifetime, returning `None` on overflow.
    #[must_use]
    pub fn checked_add(self, lifetime: Seconds) -> Option<Self> {
        let delta = i64::try_from(lifetime.as_secs()).ok()?;
        self.0.checked_add(delta).map(Self)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A non-negative number of seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seconds(u64);

impl Seconds {
    /// Zero seconds.
    pub const ZERO: Self = Self(0);

    /// Builds a lifetime in seconds.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs)
    }

    /// Returns the number of seconds.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// Whether the lifetime is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::{Seconds, Timestamp};

    #[test]
    fn addition_is_checked() {
        assert_eq!(
            Timestamp::from_secs(10).checked_add(Seconds::from_secs(5)),
            Some(Timestamp::from_secs(15))
        );
        assert_eq!(
            Timestamp::from_secs(i64::MAX).checked_add(Seconds::from_secs(1)),
            None
        );
        assert_eq!(
            Timestamp::from_secs(i64::MAX).checked_add(Seconds::from_secs(u64::MAX)),
            None
        );
    }
}
