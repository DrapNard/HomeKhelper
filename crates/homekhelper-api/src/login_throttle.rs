//! Login failure throttling.

use super::*;

impl LoginThrottle {
    pub(crate) fn key(username: &str) -> String {
        username
            .trim()
            .to_ascii_lowercase()
            .chars()
            .take(64)
            .collect()
    }

    pub(crate) fn allows(&self, username: &str) -> bool {
        let now = Instant::now();
        {
            let mut overflow = self
                .overflow_blocked_until
                .lock()
                .expect("login throttle overflow lock poisoned");
            if overflow.is_some_and(|until| until > now) {
                return false;
            }
            *overflow = None;
        }
        let mut entries = self.entries.lock().expect("login throttle lock poisoned");
        entries.retain(|_, entry| entry.blocked_until.is_none_or(|until| until > now));
        entries
            .get(&Self::key(username))
            .and_then(|entry| entry.blocked_until)
            .is_none_or(|until| until <= now)
    }

    pub(crate) fn record_failure(&self, username: &str) {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("login throttle lock poisoned");
        entries.retain(|_, entry| entry.blocked_until.is_none_or(|until| until > now));
        let key = Self::key(username);
        if entries.len() >= MAX_LOGIN_THROTTLE_ENTRIES && !entries.contains_key(&key) {
            // Never evict an active account lockout to make room for a sprayed identifier. If
            // every bounded slot is locked, fail closed briefly instead of silently dropping a
            // throttle record and allowing unlimited attempts for an untracked account.
            let evictable = entries
                .iter()
                .filter(|(_, entry)| entry.blocked_until.is_none_or(|until| until <= now))
                .map(|(key, _)| key)
                .min()
                .cloned();
            if let Some(evictable) = evictable {
                entries.remove(&evictable);
            } else {
                drop(entries);
                *self
                    .overflow_blocked_until
                    .lock()
                    .expect("login throttle overflow lock poisoned") =
                    Some(now + LOGIN_THROTTLE_DELAY);
                return;
            }
        }
        let entry = entries.entry(key).or_insert(LoginThrottleEntry {
            failures: 0,
            blocked_until: None,
        });
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= LOGIN_FAILURE_LIMIT {
            entry.failures = 0;
            entry.blocked_until = Some(now + LOGIN_THROTTLE_DELAY);
        }
    }

    pub(crate) fn clear(&self, username: &str) {
        self.entries
            .lock()
            .expect("login throttle lock poisoned")
            .remove(&Self::key(username));
    }
}
