// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The SIDs of the machine's built-in Administrator accounts (RID 500 of the local account domain
//! and of the joined domain), read from LSA. A successful answer is kept for the life of the
//! process, since the account domains change only with a reboot; a failed one is retried after
//! `endpoint.local_identity.admin_sids_retry_s` and reported in health until it succeeds. Until
//! then no RID 500 account counts as an administrator.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
enum Lookup {
    NotTried,
    Failed { retry_at: Instant },
    Ready(Arc<[String]>),
}

#[derive(Debug)]
struct AdminAccounts {
    lookup: Lookup,
}

static ACCOUNTS: Mutex<AdminAccounts> = Mutex::new(AdminAccounts {
    lookup: Lookup::NotTried,
});

impl AdminAccounts {
    /// The known SIDs, querying with `query` when none are known and the retry time has passed.
    fn sids(
        &mut self,
        now: Instant,
        retry_after: Duration,
        query: impl FnOnce() -> Result<Vec<String>, String>,
    ) -> Arc<[String]> {
        match &self.lookup {
            Lookup::Ready(sids) => return Arc::clone(sids),
            Lookup::Failed { retry_at } if now < *retry_at => return Arc::from([]),
            Lookup::Failed { .. } | Lookup::NotTried => {}
        }
        match query() {
            Ok(sids) => {
                let sids: Arc<[String]> = sids.into();
                self.lookup = Lookup::Ready(Arc::clone(&sids));
                sids
            }
            Err(error) => {
                tracing::warn!(%error, "GRDR-DAEM-0004: administrator account SIDs unavailable");
                self.lookup = Lookup::Failed {
                    retry_at: now.checked_add(retry_after).unwrap_or(now),
                };
                Arc::from([])
            }
        }
    }

    const fn unavailable(&self) -> bool {
        matches!(self.lookup, Lookup::Failed { .. })
    }
}

pub(crate) fn trusted_administrator_sids() -> Arc<[String]> {
    let retry_after = grdr_wire::limits::embedded_limits().map_or(Duration::ZERO, |limits| {
        Duration::from_secs(limits.admin_sids_retry_s)
    });
    let Ok(mut accounts) = ACCOUNTS.lock() else {
        return Arc::from([]);
    };
    accounts.sids(Instant::now(), retry_after, query_administrator_sids)
}

#[cfg(windows)]
fn query_administrator_sids() -> Result<Vec<String>, String> {
    grdr_peer_os::win_account_domain::administrator_account_sids().map_err(|err| err.to_string())
}

/// Only Windows has built-in Administrator accounts to name.
#[cfg(not(windows))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same signature as the Windows lookup"
)]
fn query_administrator_sids() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// Whether the last lookup failed, for the health summary.
pub(crate) fn administrator_sids_unavailable() -> bool {
    ACCOUNTS.lock().is_ok_and(|accounts| accounts.unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_lookup_is_retried_after_the_backoff_and_a_success_is_kept() {
        let mut accounts = AdminAccounts {
            lookup: Lookup::NotTried,
        };
        let start = Instant::now();
        let backoff = Duration::from_secs(30);
        assert!(
            accounts
                .sids(start, backoff, || Err("LsaOpenPolicy".into()))
                .is_empty()
        );
        assert!(accounts.unavailable());
        let not_yet = accounts.sids(start, backoff, || Ok(vec!["S-1-5-21-1-2-3-500".to_owned()]));
        assert!(not_yet.is_empty(), "no query before the retry time");

        let later = start.checked_add(backoff).expect("later");
        let sids = accounts.sids(later, backoff, || Ok(vec!["S-1-5-21-1-2-3-500".to_owned()]));
        assert_eq!(&*sids, ["S-1-5-21-1-2-3-500".to_owned()]);
        assert!(!accounts.unavailable());
        let kept = accounts.sids(later, backoff, || Err("never asked again".into()));
        assert_eq!(&*kept, ["S-1-5-21-1-2-3-500".to_owned()]);
    }
}
