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

struct CacheState {
    epoch: u64,
    entries: HashMap<Key, Entry>,
}

struct Entry {
    fetched: Instant,
    permissions: Option<Arc<Vec<String>>>,
}

pub(crate) struct RoleCache {
    state: Mutex<CacheState>,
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
            state: Mutex::new(CacheState {
                epoch: 0,
                entries: HashMap::new(),
            }),
            ttl: Duration::from_secs(u64::from(ttl_secs)),
            capacity: usize::try_from(capacity).unwrap_or(usize::MAX),
        }
    }

    /// The cached permissions of `id`, or what `load` reads when there is no fresh entry.
    /// Never caches a load that started before an intervening `invalidate`.
    pub(crate) fn get_or_load(
        &self,
        tenant: &str,
        id: &str,
        load: impl Fn() -> Option<Vec<String>>,
    ) -> Option<Arc<Vec<String>>> {
        let key = (tenant.to_owned(), id.to_owned());
        if let Ok(permissions) = self.load_if_epoch_matches(&key, &load) {
            return permissions;
        }
        if let Ok(permissions) = self.load_if_epoch_matches(&key, &load) {
            return permissions;
        }
        load().map(Arc::new)
    }

    fn load_if_epoch_matches(
        &self,
        key: &Key,
        load: impl Fn() -> Option<Vec<String>>,
    ) -> Result<Option<Arc<Vec<String>>>, ()> {
        let start_epoch = match self.state.lock() {
            Ok(state) => {
                if let Some(entry) = state.entries.get(key)
                    && entry.fetched.elapsed() < self.ttl
                {
                    return Ok(entry.permissions.clone());
                }
                Some(state.epoch)
            }
            Err(_) => None,
        };
        let permissions = load().map(Arc::new);
        let Some(start_epoch) = start_epoch else {
            return Ok(permissions);
        };
        let Ok(mut state) = self.state.lock() else {
            return Ok(permissions);
        };
        if state.epoch != start_epoch {
            return Err(());
        }
        if self.capacity > 0 && !self.ttl.is_zero() {
            if state.entries.len() >= self.capacity {
                state
                    .entries
                    .retain(|_, entry| entry.fetched.elapsed() < self.ttl);
            }
            if state.entries.len() >= self.capacity {
                state.entries.clear();
            }
            state.entries.insert(
                key.clone(),
                Entry {
                    fetched: Instant::now(),
                    permissions: permissions.clone(),
                },
            );
        }
        Ok(permissions)
    }

    pub(crate) fn invalidate(&self, tenant: &str, id: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.epoch = state.epoch.wrapping_add(1);
            state.entries.remove(&(tenant.to_owned(), id.to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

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
        assert!(cache.state.lock().unwrap().entries.len() <= 2);

        let off = RoleCache::new(0, 10);
        off.get_or_load("org", "x", load);
        off.get_or_load("org", "x", load);
        assert_eq!(reads.get(), 4);
    }

    #[test]
    fn concurrent_invalidate_during_load_does_not_cache_stale_permissions() {
        let cache = Arc::new(RoleCache::new(60, 100));
        let stored_perms = Arc::new(Mutex::new(vec!["response.execute".to_owned()]));
        let entered_load = Arc::new(Barrier::new(2));
        let committed_narrow = Arc::new(Barrier::new(2));
        let call_count = Arc::new(AtomicUsize::new(0));

        let cache_reader = Arc::clone(&cache);
        let perms_reader = Arc::clone(&stored_perms);
        let entered_clone = Arc::clone(&entered_load);
        let committed_clone = Arc::clone(&committed_narrow);
        let calls_clone = Arc::clone(&call_count);

        let reader = std::thread::spawn(move || {
            cache_reader.get_or_load("org", "narrowed", || {
                let n = calls_clone.fetch_add(1, Ordering::SeqCst);
                let snapshot = perms_reader.lock().unwrap().clone();
                if n == 0 {
                    entered_clone.wait();
                    committed_clone.wait();
                }
                Some(snapshot)
            })
        });

        entered_load.wait();
        *stored_perms.lock().unwrap() = vec!["overview.read".to_owned()];
        cache.invalidate("org", "narrowed");
        committed_narrow.wait();

        let observed = reader.join().unwrap().unwrap();
        assert_eq!(observed.as_ref(), &vec!["overview.read".to_owned()]);
        let subsequent = cache
            .get_or_load("org", "narrowed", || Some(vec!["unexpected".to_owned()]))
            .unwrap();
        assert_eq!(subsequent.as_ref(), &vec!["overview.read".to_owned()]);
    }

    #[test]
    fn repeated_invalidations_during_reload_never_poison_the_cache() {
        let cache = Arc::new(RoleCache::new(60, 100));
        let stored_perms = Arc::new(Mutex::new(vec!["v1".to_owned()]));
        let load_calls = AtomicUsize::new(0);

        let observed = cache
            .get_or_load("org", "role", || {
                let n = load_calls.fetch_add(1, Ordering::SeqCst);
                let snapshot = stored_perms.lock().unwrap().clone();
                if n < 2 {
                    *stored_perms.lock().unwrap() = vec![format!("v{}", n + 2)];
                    cache.invalidate("org", "role");
                }
                Some(snapshot)
            })
            .unwrap();
        assert_eq!(observed.as_ref(), &vec!["v3".to_owned()]);
        let next = cache
            .get_or_load("org", "role", || Some(vec!["v3".to_owned()]))
            .unwrap();
        assert_eq!(next.as_ref(), &vec!["v3".to_owned()]);
    }
}
