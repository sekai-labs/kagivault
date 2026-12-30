//! TTL- and capacity-bounded ephemeral handshake maps.
//!
//! Pending registrations and logins carry server-side OPAQUE state between the
//! `/start` and `/finish` calls. Entries expire after [`HANDSHAKE_TTL_SECS`] and
//! each map is capped so unauthenticated start requests cannot grow memory
//! without bound. When full of live entries, new handshakes fail closed rather
//! than evicting another client's in-flight handshake.

use std::collections::HashMap;

use kagivault_domain::{AccountId, Timestamp};

/// Lifetime of a pending handshake entry.
pub(crate) const HANDSHAKE_TTL_SECS: i64 = 300;
/// Maximum number of live entries in each pending handshake map.
pub(crate) const MAX_PENDING_HANDSHAKES: usize = 10_000;

/// Pending OPAQUE registration binding an email to its selected account id.
#[derive(Clone, Debug)]
pub(crate) struct PendingRegistration {
    pub(crate) account_id: AccountId,
    pub(crate) expires_at: i64,
}

impl PendingRegistration {
    pub(crate) fn new(account_id: AccountId, now: Timestamp) -> Self {
        Self {
            account_id,
            expires_at: now.as_secs().saturating_add(HANDSHAKE_TTL_SECS),
        }
    }
}

/// Pending OPAQUE login or recovery handshake state.
#[derive(Clone, Debug)]
pub(crate) struct PendingHandshake {
    pub(crate) account_id: Option<AccountId>,
    pub(crate) opaque_state: Vec<u8>,
    pub(crate) expires_at: i64,
}

impl PendingHandshake {
    pub(crate) fn new(
        account_id: Option<AccountId>,
        opaque_state: Vec<u8>,
        now: Timestamp,
    ) -> Self {
        Self {
            account_id,
            opaque_state,
            expires_at: now.as_secs().saturating_add(HANDSHAKE_TTL_SECS),
        }
    }
}

fn insert_bounded<V>(
    map: &mut HashMap<String, V>,
    key: String,
    value: V,
    now: Timestamp,
    max_entries: usize,
    expires_at: impl Fn(&V) -> i64,
) -> bool {
    if !map.contains_key(&key) && map.len() >= max_entries {
        map.retain(|_, entry| now.as_secs() <= expires_at(entry));
        if map.len() >= max_entries {
            return false;
        }
    }
    map.insert(key, value);
    true
}

/// Inserts a pending registration, pruning expired entries at the cap.
/// Returns `false` when the cap is reached with live entries.
pub(crate) fn insert_registration(
    map: &mut HashMap<String, PendingRegistration>,
    key: String,
    value: PendingRegistration,
    now: Timestamp,
) -> bool {
    insert_bounded(map, key, value, now, MAX_PENDING_HANDSHAKES, |entry| {
        entry.expires_at
    })
}

/// Removes and returns a pending registration if present and unexpired.
pub(crate) fn take_registration(
    map: &mut HashMap<String, PendingRegistration>,
    key: &str,
    now: Timestamp,
) -> Option<AccountId> {
    let entry = map.remove(key)?;
    (now.as_secs() <= entry.expires_at).then_some(entry.account_id)
}

/// Inserts a pending login or recovery handshake, pruning expired entries at
/// the cap. Returns `false` when the cap is reached with live entries.
pub(crate) fn insert_login(
    map: &mut HashMap<String, PendingHandshake>,
    key: String,
    value: PendingHandshake,
    now: Timestamp,
) -> bool {
    insert_bounded(map, key, value, now, MAX_PENDING_HANDSHAKES, |entry| {
        entry.expires_at
    })
}

/// Removes and returns a pending login if present and unexpired.
pub(crate) fn take_login(
    map: &mut HashMap<String, PendingHandshake>,
    key: &str,
    now: Timestamp,
) -> Option<PendingHandshake> {
    let entry = map.remove(key)?;
    (now.as_secs() <= entry.expires_at).then_some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn now(secs: i64) -> Timestamp {
        Timestamp::from_secs(secs)
    }

    fn account() -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(1))
    }

    fn login(now: Timestamp) -> PendingHandshake {
        PendingHandshake::new(Some(account()), b"state".to_vec(), now)
    }

    #[test]
    fn entries_expire_and_are_removed_on_take() {
        let mut logins = HashMap::new();
        assert!(insert_login(
            &mut logins,
            "a".into(),
            login(now(1_000)),
            now(1_000)
        ));
        assert!(take_login(&mut logins, "a", now(1_000 + HANDSHAKE_TTL_SECS)).is_some());
        assert!(logins.is_empty());

        assert!(insert_login(
            &mut logins,
            "b".into(),
            login(now(1_000)),
            now(1_000)
        ));
        assert!(take_login(&mut logins, "b", now(1_001 + HANDSHAKE_TTL_SECS)).is_none());
        assert!(logins.is_empty());
    }

    #[test]
    fn cap_prunes_expired_entries_and_fails_closed_when_full() {
        let mut logins = HashMap::new();
        let t = now(2_000);
        let insert = |map: &mut HashMap<String, PendingHandshake>, key: &str, at: Timestamp| {
            insert_bounded(map, key.into(), login(at), at, 2, |entry| entry.expires_at)
        };
        assert!(insert(&mut logins, "a", t));
        assert!(insert(&mut logins, "b", t));
        // Replace existing key at cap without pruning active entries.
        assert!(insert(&mut logins, "a", t));
        // New active key at cap fails closed; active entries stay.
        assert!(!insert(&mut logins, "c", t));
        assert_eq!(logins.len(), 2);
        assert!(logins.contains_key("a") && logins.contains_key("b"));

        // After TTL expiry, pruning makes room for a new key.
        let later = now(2_000 + HANDSHAKE_TTL_SECS + 1);
        assert!(insert(&mut logins, "c", later));
        assert_eq!(logins.len(), 1);
        assert!(logins.contains_key("c"));
    }

    #[test]
    fn registrations_use_the_same_ttl_and_removal() {
        let mut registrations = HashMap::new();
        let t = now(3_000);
        assert!(insert_registration(
            &mut registrations,
            "a".into(),
            PendingRegistration::new(account(), t),
            t,
        ));
        assert_eq!(
            take_registration(&mut registrations, "a", now(3_001)),
            Some(account())
        );
        assert!(registrations.is_empty());
        assert!(insert_registration(
            &mut registrations,
            "b".into(),
            PendingRegistration::new(account(), t),
            t,
        ));
        assert_eq!(
            take_registration(&mut registrations, "b", now(3_000 + HANDSHAKE_TTL_SECS + 1)),
            None
        );
    }
}
