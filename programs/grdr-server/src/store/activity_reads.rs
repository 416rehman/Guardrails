// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use grdr_core::session;
use grdr_model::activity::{SnapshotRecords, SnapshotSource};
use grdr_model::error::CODE_NOT_FOUND;
use grdr_model::{
    ActionAttempt, CodedError, DecisionReceipt, IdentityMode, SessionDetailResponse,
    SessionSummary, SignatureStatus, summarize_session_turns, summarize_sessions, verify_receipt,
};
use grdr_ports::SingleCtx;

use super::session_history::merge_history;
use super::surfaces_exports::{OutboxMode, owns_unassigned, tenant_evidence};
use super::{AppState, StoreData, users};

/// Activity reads in flight per organisation, bounded by `[activity] concurrent_reads_per_org`.
#[derive(Debug, Default)]
pub(crate) struct ActivityReadGate {
    in_flight: Mutex<BTreeMap<String, u32>>,
}

/// One admitted Activity read; dropping it frees the organisation's slot.
pub(crate) struct ActivityReadPermit {
    gate: Arc<ActivityReadGate>,
    tenant: String,
}

/// The last tail poll of each principal, so a client polls no faster than
/// `[activity] tail_min_interval_ms`.
#[derive(Debug, Default)]
pub(crate) struct TailPollGate {
    last: Mutex<BTreeMap<(String, String), Instant>>,
}

/// A source over this server's records for one organisation, and how that organisation shows
/// people.
pub(crate) struct OrgActivity {
    pub source: SnapshotSource,
    pub sessions: Vec<SessionSummary>,
    pub identity_mode: IdentityMode,
}

impl ActivityReadGate {
    /// Admits a read for `tenant` unless it already has `max` in flight.
    pub(crate) fn admit(self: &Arc<Self>, tenant: &str, max: u32) -> Option<ActivityReadPermit> {
        let mut in_flight = recover(&self.in_flight);
        let slot = in_flight.entry(tenant.to_owned()).or_default();
        if *slot >= max {
            return None;
        }
        *slot = slot.saturating_add(1);
        Some(ActivityReadPermit {
            gate: Arc::clone(self),
            tenant: tenant.to_owned(),
        })
    }
}

impl Drop for ActivityReadPermit {
    fn drop(&mut self) {
        let mut in_flight = recover(&self.gate.in_flight);
        let done = in_flight.get_mut(&self.tenant).is_some_and(|slot| {
            *slot = slot.saturating_sub(1);
            *slot == 0
        });
        if done {
            in_flight.remove(&self.tenant);
        }
    }
}

impl TailPollGate {
    /// Records a poll by `principal` of `tenant` at `now` unless its previous one was less than
    /// `interval` ago. Polls older than the interval are forgotten, so the map holds at most
    /// the principals that polled within the last interval.
    pub(crate) fn admit(
        &self,
        tenant: &str,
        principal: &str,
        interval: Duration,
        now: Instant,
    ) -> bool {
        let mut last = recover(&self.last);
        last.retain(|_, at| now.saturating_duration_since(*at) < interval);
        let key = (tenant.to_owned(), principal.to_owned());
        if last.contains_key(&key) {
            return false;
        }
        last.insert(key, now);
        true
    }
}

impl AppState {
    /// Summarised sessions built strictly from the records `tenant` owns.
    pub(crate) async fn org_sessions(&self, tenant: &SingleCtx) -> Vec<SessionSummary> {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let owned = tenant_evidence(&guard, tenant, local);
        summarize_sessions_for(&owned, &guard, tenant.organisation_id().as_str())
    }

    /// Detail for one session, built strictly from the records `tenant` owns.
    pub(crate) async fn org_session_detail(
        &self,
        tenant: &SingleCtx,
        session_id: &str,
    ) -> Result<SessionDetailResponse, CodedError> {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let org = tenant.organisation_id().as_str();
        let history = self.durable_session_history(session_id).await;
        let guard = self.inner.read().await;
        let mut owned = tenant_evidence(&guard, tenant, local);
        merge_history(&mut owned, &guard, org, local, history);
        build_session_detail(self, &owned, org, session_id)
    }

    /// Activity rows over the receipts, attempts and Findings this server holds for `tenant`,
    /// with people shown the way the organisation's privacy settings say. Only records the
    /// organisation owns are read, the same ownership every other tenant read uses (D-35). The
    /// store keeps the newest `MAX_RETAINED_EVENTS` receipts; what it dropped of this
    /// organisation's is reported as a gap, and the revision counts every receipt and Finding
    /// the organisation ever had, so it only moves forward and says nothing of other tenants.
    pub(crate) async fn org_activity(&self, tenant: &SingleCtx) -> OrgActivity {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let org = tenant.organisation_id().as_str();
        let mut owned = tenant_evidence(&guard, tenant, local);
        let sessions = summarize_sessions_for(&owned, &guard, org);
        users::mask_attempts(&mut owned.attempts, &guard, org);
        let horizon = guard.retained.for_org(org, owns_unassigned(org, local));
        let held = u64::try_from(owned.receipts.len().saturating_add(owned.findings.len()))
            .unwrap_or(u64::MAX);
        let source = SnapshotSource::new(&SnapshotRecords {
            receipts: &owned.receipts,
            attempts: &owned.attempts,
            findings: &owned.findings,
            sessions: &sessions,
            revision: held.saturating_add(horizon.dropped_receipts),
            dropped_through: horizon.dropped_through,
        });
        OrgActivity {
            source,
            sessions,
            identity_mode: guard.effective_privacy_for(org).identity_mode,
        }
    }
}

pub(super) fn summarize_sessions_for(
    data: &StoreData,
    mask_source: &StoreData,
    org_id: &str,
) -> Vec<SessionSummary> {
    let states = session::replay_session_states(&data.attempts, &data.receipts);
    let mut summaries = summarize_sessions(&data.attempts, &data.receipts);
    session::attach_session_labels(&mut summaries, &states);
    users::mask_sessions(&mut summaries, mask_source, org_id);
    summaries
}

pub(super) fn build_session_detail(
    state: &AppState,
    data: &StoreData,
    org_id: &str,
    session_id: &str,
) -> Result<SessionDetailResponse, CodedError> {
    let summary = summarize_sessions_for(data, data, org_id)
        .into_iter()
        .find(|s| s.id == session_id)
        .ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                format!("Session `{session_id}` was not found."),
                "Return to Sessions to pick an active session.",
            )
        })?;

    let mut attempts: Vec<ActionAttempt> = data
        .attempts
        .iter()
        .filter(|a| a.session_id == session_id)
        .cloned()
        .collect();
    users::mask_attempts(&mut attempts, data, org_id);

    let enrolled_keys = state.receipt_device_keys()?;
    let fleet_keys = state.trusted_keys();
    let receipts: Vec<DecisionReceipt> = data
        .receipts
        .iter()
        .filter(|r| r.session_id == session_id)
        .cloned()
        .map(|mut r| {
            let status = match enrolled_keys.get(&r.device_id) {
                Some(keys) if verify_receipt(&r, keys) == SignatureStatus::Verified => {
                    SignatureStatus::Verified
                }
                _ => verify_receipt(&r, &fleet_keys),
            };
            r.signature_verified = match status {
                SignatureStatus::Verified => Some(true),
                SignatureStatus::Invalid => Some(false),
                SignatureStatus::Unsigned => None,
            };
            r
        })
        .collect();

    let turns = summarize_session_turns(&attempts, &receipts);
    let user = summary.user_id.as_deref().and_then(|uid| {
        users::build_user_profiles_for(data, org_id)
            .into_iter()
            .find(|u| u.id == uid)
    });

    Ok(SessionDetailResponse {
        session: summary,
        attempts,
        receipts,
        turns,
        user,
    })
}

/// A poisoned lock still guards a valid map: every update leaves it consistent.
fn recover<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_bounds_reads_per_organisation_and_frees_slots() {
        let gate = Arc::new(ActivityReadGate::default());
        let first = gate.admit("org_a", 2);
        let second = gate.admit("org_a", 2);
        assert!(first.is_some() && second.is_some());
        assert!(gate.admit("org_a", 2).is_none());
        assert!(
            gate.admit("org_b", 2).is_some(),
            "organisations do not share slots"
        );
        drop(first);
        assert!(gate.admit("org_a", 2).is_some());
    }

    #[test]
    fn a_poisoned_gate_keeps_admitting_reads() {
        let gate = Arc::new(ActivityReadGate::default());
        let poisoner = Arc::clone(&gate);
        let _ = std::thread::spawn(move || {
            let _held = poisoner.in_flight.lock();
            panic!("poison the gate");
        })
        .join();
        assert!(gate.in_flight.is_poisoned());
        let permit = gate.admit("org_a", 1);
        assert!(
            permit.is_some(),
            "a poisoned lock does not refuse reads forever"
        );
        assert!(gate.admit("org_a", 1).is_none());
        drop(permit);
        assert!(gate.admit("org_a", 1).is_some());
    }

    #[test]
    fn tail_polls_are_spaced_per_principal() {
        let gate = TailPollGate::default();
        let start = Instant::now();
        let interval = Duration::from_millis(2_000);
        assert!(gate.admit("org_a", "usr_a", interval, start));
        assert!(!gate.admit(
            "org_a",
            "usr_a",
            interval,
            start + Duration::from_millis(500)
        ));
        assert!(gate.admit(
            "org_a",
            "usr_b",
            interval,
            start + Duration::from_millis(500)
        ));
        assert!(gate.admit("org_a", "usr_a", interval, start + interval));
    }
}
