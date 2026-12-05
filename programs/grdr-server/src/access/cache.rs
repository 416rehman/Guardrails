// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A bounded, time-boxed copy of the custom roles decisions read. Every Console decision resolves
//! the caller's custom roles, and the live streams decide once per event per subscriber, so the
//! budget is at most one store read per custom role per `custom_role_cache_secs` on each replica;
//! built-in roles never read the store. Key: (organisation, role id). A change on this replica
//! drops its entry at once; one on another replica is seen when the entry expires.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Key = (String, String);

struct Entry {
    fetched: Instant,
    permissions: Option<Arc<Vec<String>>>,
}

pub(crate) struct RoleCache {
    entries: Mutex<HashMap<Key, Entry>>,
    ttl: Duration,
    capacity: usize,
}

impl RoleCache {
    /// A cache sized by `server.tenancy` in `contracts/limits.toml`.
    pub(crate) fn from_limits(tenancy: &grdr_schema::limits::ServerTenancyLimits) -> Self {
        Self::new(
            tenancy.custom_role_cache_secs,
            tenancy.custom_role_cache_entries,
        )
    }

    pub(crate) fn new(ttl_secs: u32, capacity: u32) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl: Duration::from_secs(u64::from(ttl_secs)),
            capacity: usize::try_from(capacity).unwrap_or(usize::MAX),
        }
    }

    /// The cached permissions of `id`, or what `load` reads when there is no fresh entry.
    pub(crate) fn get_or_load(
        &self,
        tenant: &str,
        id: &str,
        load: impl FnOnce() -> Option<Vec<String>>,
    ) -> Option<Arc<Vec<String>>> {
        let key = (tenant.to_owned(), id.to_owned());
        if let Ok(entries) = self.entries.lock()
            && let Some(entry) = entries.get(&key)
            && entry.fetched.elapsed() < self.ttl
        {
            return entry.permissions.clone();
        }
        let permissions = load().map(Arc::new);
        if self.capacity > 0
            && !self.ttl.is_zero()
            && let Ok(mut entries) = self.entries.lock()
        {
            if entries.len() >= self.capacity {
                entries.retain(|_, entry| entry.fetched.elapsed() < self.ttl);
            }
            if entries.len() >= self.capacity {
                entries.clear();
            }
            entries.insert(
                key,
                Entry {
                    fetched: Instant::now(),
                    permissions: permissions.clone(),
                },
            );
        }
        permissions
    }

    pub(crate) fn invalidate(&self, tenant: &str, id: &str) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(&(tenant.to_owned(), id.to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn a_fresh_entry_is_reused_until_invalidated_and_the_cache_stays_bounded() {
        let cache = RoleCache::new(60, 2);
        let reads = Cell::new(0);
        let load = || {
            reads.set(reads.get() + 1);
            Some(vec!["audit.read".to_owned()])
        };
        for _ in 0..3 {
            assert!(cache.get_or_load("org", "help-desk", load).is_some());
        }
        assert_eq!(reads.get(), 1);
        cache.invalidate("org", "help-desk");
        assert!(cache.get_or_load("org", "help-desk", load).is_some());
        assert_eq!(reads.get(), 2);
        assert!(cache.get_or_load("org", "a", || None).is_none());
        assert!(cache.get_or_load("org", "b", || None).is_none());
        assert!(cache.entries.lock().unwrap().len() <= 2);

        let off = RoleCache::new(0, 10);
        off.get_or_load("org", "x", load);
        off.get_or_load("org", "x", load);
        assert_eq!(reads.get(), 4);
    }
}
