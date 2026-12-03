// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Admission for tunnels (CONNECT and SOCKS5). A connection takes a place in the listener's pool
//! as it is accepted, and an authenticated session also takes a place in its own smaller pool, so
//! one session cannot use up the listener's places. When either pool is full the new connection
//! is refused at once; nothing waits, so nobody else is held up behind it.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ProxyError;
use crate::session_pools::SessionPools;

#[derive(Debug)]
pub struct TunnelAdmission {
    listener: Arc<Semaphore>,
    sessions: SessionPools,
}

/// A place in a session's tunnel pool, held until its tunnel ends.
#[derive(Debug)]
pub(crate) struct SessionTunnelSlot {
    _place: OwnedSemaphorePermit,
}

impl TunnelAdmission {
    #[must_use]
    pub fn new(max_tunnels: usize, max_tunnels_per_session: usize) -> Self {
        Self {
            listener: Arc::new(Semaphore::new(max_tunnels)),
            sessions: SessionPools::new(max_tunnels_per_session),
        }
    }

    /// A place for one more accepted connection, or `None` when the listener is full.
    pub(crate) fn admit_connection(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.listener).try_acquire_owned().ok()
    }

    pub(crate) fn admit_session(&self, session_id: &str) -> Result<SessionTunnelSlot, ProxyError> {
        self.sessions
            .pool(session_id)
            .try_acquire_owned()
            .map(|place| SessionTunnelSlot { _place: place })
            .map_err(|_| {
                ProxyError::PolicyDenied(
                    "GRDR-PROXY-0006: this session already holds as many tunnels as it may; \
                     close one and retry"
                        .into(),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_refused_at_its_cap_while_others_and_the_listener_stay_open() {
        let admission = TunnelAdmission::new(10, 2);
        let first = admission.admit_session("a").unwrap();
        let _second = admission.admit_session("a").unwrap();
        assert!(admission.admit_session("a").is_err());
        assert!(admission.admit_session("b").is_ok());
        assert!(admission.admit_connection().is_some());

        drop(first);
        assert!(admission.admit_session("a").is_ok());
    }

    #[test]
    fn a_full_listener_refuses_instead_of_waiting() {
        let admission = TunnelAdmission::new(1, 1);
        let held = admission.admit_connection().unwrap();
        assert!(admission.admit_connection().is_none());
        drop(held);
        assert!(admission.admit_connection().is_some());
    }
}
