// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Callback subscription handle lifecycle and reentrancy tracking.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};

use crate::queue::SubscriberCloseHandle;

thread_local! {
    static ACTIVE_CALLBACK_RUNTIMES: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct CallbackSlot {
    pub(crate) close_handle: SubscriberCloseHandle,
    pub(crate) join: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) type CallbackRegistry = Mutex<BTreeMap<u64, Arc<CallbackSlot>>>;

/// Handle returned when registering a callback subscriber via [`crate::Kit::subscribe_callback`].
/// Dropping the handle unsubscribes, releases the subscriber slot, and joins the callback thread.
#[must_use = "dropping SubscriptionHandle immediately unsubscribes"]
pub struct SubscriptionHandle {
    id: u64,
    slot: Option<Arc<CallbackSlot>>,
    registry: Weak<CallbackRegistry>,
}

impl SubscriptionHandle {
    pub(crate) fn new(id: u64, slot: Arc<CallbackSlot>, registry: Weak<CallbackRegistry>) -> Self {
        Self {
            id,
            slot: Some(slot),
            registry,
        }
    }
}

impl Drop for SubscriptionHandle {
    fn drop(&mut self) {
        let Some(slot) = self.slot.take() else {
            return;
        };
        slot.close_handle.close();
        if let Some(registry) = self.registry.upgrade()
            && let Ok(mut cbs) = registry.lock()
        {
            cbs.remove(&self.id);
        }
        let handle = slot.join.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = handle
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

pub(crate) struct CallbackRuntimeGuard {
    id: u64,
}

impl CallbackRuntimeGuard {
    pub(crate) fn enter(id: u64) -> Self {
        ACTIVE_CALLBACK_RUNTIMES.with(|ids| ids.borrow_mut().push(id));
        Self { id }
    }

    pub(crate) fn is_active(id: u64) -> bool {
        ACTIVE_CALLBACK_RUNTIMES.with(|ids| ids.borrow().contains(&id))
    }
}

impl Drop for CallbackRuntimeGuard {
    fn drop(&mut self) {
        ACTIVE_CALLBACK_RUNTIMES.with(|ids| {
            let mut list = ids.borrow_mut();
            if let Some(pos) = list.iter().rposition(|x| *x == self.id) {
                list.remove(pos);
            }
        });
    }
}
