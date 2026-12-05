// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_model::activity::{SnapshotRecords, SnapshotSource};

use super::AppState;
use super::users;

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

impl ActivityReadGate {
    /// Admits a read for `tenant` unless it already has `max` in flight.
    pub(crate) fn admit(self: &Arc<Self>, tenant: &str, max: u32) -> Option<ActivityReadPermit> {
        let mut in_flight = self.in_flight.lock().ok()?;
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
        if let Ok(mut in_flight) = self.gate.in_flight.lock() {
            let done = in_flight.get_mut(&self.tenant).is_some_and(|slot| {
                *slot = slot.saturating_sub(1);
                *slot == 0
            });
            if done {
                in_flight.remove(&self.tenant);
            }
        }
    }
}

impl AppState {
    /// Activity rows over the receipts, attempts and Findings this server holds, with people
    /// shown the way the organisation's privacy settings say.
    pub(crate) async fn activity_snapshot(&self) -> SnapshotSource {
        let sessions = self.sessions().await;
        let guard = self.inner.read().await;
        let mut attempts = guard.attempts.clone();
        users::mask_attempts(&mut attempts, &guard);
        let revision = u64::try_from(guard.receipts.len().saturating_add(guard.findings.len()))
            .unwrap_or(u64::MAX);
        SnapshotSource::new(&SnapshotRecords {
            receipts: &guard.receipts,
            attempts: &attempts,
            findings: &guard.findings,
            sessions: &sessions,
            revision,
        })
    }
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
}
