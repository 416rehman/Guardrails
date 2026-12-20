// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounds routine audit entries per subject. A window records up to its budget; every further
//! entry of the window is counted on the last recorded one instead of being stored, so a burst
//! never grows the history or displaces what was recorded before it.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};

/// One subject's open window for one kind.
struct Window {
    opened: Timestamp,
    recorded: u32,
    merged: u32,
    anchor_id: String,
}

/// What happens to an entry offered to the limiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Store the entry.
    Record,
    /// Do not store it: the entry `anchor_id` now stands for `repeat_count` events.
    Merged {
        anchor_id: String,
        repeat_count: u32,
    },
}

/// The bounds a window applies, read from `contracts/limits.toml`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WindowBounds {
    pub(crate) window: SignedDuration,
    pub(crate) budget: u32,
    pub(crate) max_windows: usize,
}

#[derive(Default)]
pub(crate) struct AuditLimiter {
    anonymous: BTreeMap<(String, String), Window>,
    tenants: BTreeMap<(String, String, String), Window>,
}

impl AuditLimiter {
    pub(crate) fn admit(
        &mut self,
        org_id: Option<&str>,
        kind: &str,
        subject: &str,
        entry_id: &str,
        at: Timestamp,
        bounds: WindowBounds,
    ) -> Admission {
        match org_id {
            Some(org) => {
                let key = (org.to_owned(), kind.to_owned(), subject.to_owned());
                admit_in(&mut self.tenants, key, entry_id, at, bounds)
            }
            None => {
                let key = (kind.to_owned(), subject.to_owned());
                admit_in(&mut self.anonymous, key, entry_id, at, bounds)
            }
        }
    }

    pub(crate) fn replace_anchor(
        &mut self,
        org_id: Option<&str>,
        kind: &str,
        subject: &str,
        anchor_id: &str,
    ) {
        let window = match org_id {
            Some(org) => {
                self.tenants
                    .get_mut(&(org.to_owned(), kind.to_owned(), subject.to_owned()))
            }
            None => self
                .anonymous
                .get_mut(&(kind.to_owned(), subject.to_owned())),
        };
        if let Some(window) = window {
            window.anchor_id = anchor_id.to_owned();
            window.merged = 0;
        }
    }
}

fn admit_in<K: Ord + Clone>(
    windows: &mut BTreeMap<K, Window>,
    key: K,
    entry_id: &str,
    at: Timestamp,
    bounds: WindowBounds,
) -> Admission {
    let open = windows
        .get(&key)
        .is_some_and(|w| !has_expired(w, at, bounds.window));
    if !open {
        make_room(windows, at, bounds);
        windows.insert(
            key,
            Window {
                opened: at,
                recorded: 1,
                merged: 0,
                anchor_id: entry_id.to_owned(),
            },
        );
        return Admission::Record;
    }
    let Some(window) = windows.get_mut(&key) else {
        return Admission::Record;
    };
    if window.recorded < bounds.budget {
        window.recorded = window.recorded.saturating_add(1);
        window.anchor_id = entry_id.to_owned();
        return Admission::Record;
    }
    window.merged = window.merged.saturating_add(1);
    Admission::Merged {
        anchor_id: window.anchor_id.clone(),
        repeat_count: window.merged.saturating_add(1),
    }
}

/// Drops expired windows, then the oldest ones, until a new window fits.
fn make_room<K: Ord + Clone>(
    windows: &mut BTreeMap<K, Window>,
    now: Timestamp,
    bounds: WindowBounds,
) {
    if windows.len() < bounds.max_windows {
        return;
    }
    windows.retain(|_, w| !has_expired(w, now, bounds.window));
    while windows.len() >= bounds.max_windows {
        let Some(oldest) = windows
            .iter()
            .min_by_key(|(_, w)| w.opened)
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        windows.remove(&oldest);
    }
}

fn has_expired(window: &Window, now: Timestamp, length: SignedDuration) -> bool {
    window
        .opened
        .checked_add(length)
        .is_ok_and(|end| now >= end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds(budget: u32, max_windows: usize) -> WindowBounds {
        WindowBounds {
            window: SignedDuration::from_secs(60),
            budget,
            max_windows,
        }
    }

    #[test]
    fn a_window_records_its_budget_then_counts_the_rest_on_the_last_recorded_entry() {
        let mut limiter = AuditLimiter::default();
        let at = Timestamp::UNIX_EPOCH;
        let outcomes: Vec<Admission> = (0..4)
            .map(|n| {
                limiter.admit(
                    Some("org_a"),
                    "device.token_denied",
                    "dev_1",
                    &format!("aud_{n}"),
                    at,
                    bounds(2, 10),
                )
            })
            .collect();
        assert_eq!(
            outcomes,
            [
                Admission::Record,
                Admission::Record,
                Admission::Merged {
                    anchor_id: "aud_1".into(),
                    repeat_count: 2
                },
                Admission::Merged {
                    anchor_id: "aud_1".into(),
                    repeat_count: 3
                },
            ]
        );
    }

    #[test]
    fn a_new_window_opens_when_the_old_one_runs_out() {
        let mut limiter = AuditLimiter::default();
        let at = Timestamp::UNIX_EPOCH;
        let later = at
            .checked_add(SignedDuration::from_secs(61))
            .expect("later");
        assert_eq!(
            limiter.admit(Some("org_a"), "k", "s", "aud_0", at, bounds(1, 10)),
            Admission::Record
        );
        assert_eq!(
            limiter.admit(Some("org_a"), "k", "s", "aud_1", later, bounds(1, 10)),
            Admission::Record
        );
    }

    #[test]
    fn the_table_stays_within_its_bound() {
        let mut limiter = AuditLimiter::default();
        let at = Timestamp::UNIX_EPOCH;
        for n in 0..50 {
            limiter.admit(
                Some("org_a"),
                "k",
                &format!("s{n}"),
                &format!("aud_{n}"),
                at,
                bounds(1, 5),
            );
        }
        assert!(limiter.tenants.len() <= 5);
    }

    #[test]
    fn anonymous_flood_never_evicts_tenant_windows_and_tenants_stay_isolated() {
        let mut limiter = AuditLimiter::default();
        let at = Timestamp::UNIX_EPOCH;
        assert_eq!(
            limiter.admit(
                Some("org_a"),
                "device.token_denied",
                "shared_sub",
                "aud_a0",
                at,
                bounds(1, 3),
            ),
            Admission::Record
        );
        assert_eq!(
            limiter.admit(
                Some("org_b"),
                "device.token_denied",
                "shared_sub",
                "aud_b0",
                at,
                bounds(1, 3),
            ),
            Admission::Record
        );
        for n in 0..50 {
            limiter.admit(
                None,
                "device.token_denied",
                &format!("anon_{n}"),
                &format!("aud_anon_{n}"),
                at,
                bounds(1, 3),
            );
        }
        assert!(limiter.anonymous.len() <= 3);
        assert_eq!(
            limiter.admit(
                Some("org_a"),
                "device.token_denied",
                "shared_sub",
                "aud_a1",
                at,
                bounds(1, 3),
            ),
            Admission::Merged {
                anchor_id: "aud_a0".into(),
                repeat_count: 2,
            }
        );
        limiter.replace_anchor(Some("org_a"), "device.token_denied", "shared_sub", "aud_a2");
        assert_eq!(
            limiter.admit(
                Some("org_a"),
                "device.token_denied",
                "shared_sub",
                "aud_a3",
                at,
                bounds(1, 3),
            ),
            Admission::Merged {
                anchor_id: "aud_a2".into(),
                repeat_count: 2,
            }
        );
    }
}
