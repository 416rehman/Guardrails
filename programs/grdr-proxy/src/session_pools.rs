// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One counting pool per agent session id, shared by everything that session does at once and
//! forgotten when the last holder lets go of it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::Semaphore;

#[derive(Debug)]
pub(crate) struct SessionPools {
    permits: usize,
    pools: Mutex<HashMap<String, Weak<Semaphore>>>,
}

impl SessionPools {
    pub(crate) fn new(permits_per_session: usize) -> Self {
        Self {
            permits: permits_per_session,
            pools: Mutex::new(HashMap::new()),
        }
    }

    /// The live pool of `session_id`, created on first use.
    pub(crate) fn pool(&self, session_id: &str) -> Arc<Semaphore> {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(live) = pools.get(session_id).and_then(Weak::upgrade) {
            return live;
        }
        pools.retain(|_, pool| pool.strong_count() > 0);
        let fresh = Arc::new(Semaphore::new(self.permits));
        pools.insert(session_id.to_owned(), Arc::downgrade(&fresh));
        fresh
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.pools
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}
