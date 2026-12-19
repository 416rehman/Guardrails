// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Findings for telemetry that stays missing: one per (device, epoch, lane) whose oldest open
//! gap has waited longer than the organisation's setting.

use std::collections::BTreeSet;

use grdr_crypto::sha256_hex;
use grdr_model::{
    Device, Finding, FindingClass, FindingLifecycle, FindingSeverity, TelemetryGapSummary,
    TelemetryLane,
};
use jiff::{Timestamp, ToSpan as _};

use super::{AppState, StoreData};

const GAP_FINDING_PREFIX: &str = "fnd_gap_";

/// What a reconcile pass changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GapFindingChanges {
    pub(crate) raised: usize,
    pub(crate) resolved: usize,
}

impl GapFindingChanges {
    pub(crate) fn any(self) -> bool {
        self.raised > 0 || self.resolved > 0
    }
}

struct GapFindingPlan {
    raise: Vec<Finding>,
    resolve: BTreeSet<String>,
}

fn finding_id(device_id: &str, epoch: u64, lane: TelemetryLane) -> String {
    let digest = sha256_hex(format!("{device_id}\n{epoch}\n{}", lane.as_str()).as_bytes());
    format!(
        "{GAP_FINDING_PREFIX}{}",
        digest.get(..32).unwrap_or(&digest)
    )
}

fn aged_streams(device: &Device, now: Timestamp, after_s: i64) -> BTreeSet<(u64, TelemetryLane)> {
    let cutoff = now.checked_sub(after_s.seconds()).unwrap_or(Timestamp::MIN);
    device
        .telemetry
        .gaps
        .iter()
        .filter(|gap| gap.is_open() && gap.detected_at <= cutoff)
        .map(|gap| (gap.epoch, gap.lane))
        .collect()
}

fn raise(device: &Device, epoch: u64, lane: TelemetryLane, now: Timestamp) -> Finding {
    let missing: Vec<&TelemetryGapSummary> = device
        .telemetry
        .gaps
        .iter()
        .filter(|gap| gap.is_open() && gap.epoch == epoch && gap.lane == lane)
        .collect();
    let first = missing.iter().map(|gap| gap.start_seq).min().unwrap_or(0);
    let last = missing.iter().map(|gap| gap.end_seq).max().unwrap_or(0);
    Finding {
        id: finding_id(&device.id, epoch, lane),
        session_id: String::new(),
        device_id: device.id.clone(),
        device_name: device.hostname.clone(),
        agent_name: String::new(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::Medium,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: format!("Activity missing from {}", device.hostname),
        summary: format!(
            "Records {first} to {last} of the {} lane never arrived and the machine has not said why.",
            lane.as_str()
        ),
        target: format!("{}/{epoch}/{}", device.id, lane.as_str()),
        detected_at: now,
    }
}

fn plan_gap_findings(data: &StoreData, now: Timestamp, after_s: i64) -> GapFindingPlan {
    let mut live_ids = BTreeSet::new();
    let mut raise_findings = Vec::new();
    for device in &data.devices {
        for (epoch, lane) in aged_streams(device, now, after_s) {
            let id = finding_id(&device.id, epoch, lane);
            let current = data.findings.iter().find(|f| f.id == id);
            if current.is_none_or(|f| f.lifecycle == FindingLifecycle::Resolved) {
                raise_findings.push(raise(device, epoch, lane, now));
            }
            live_ids.insert(id);
        }
    }
    let resolve = data
        .findings
        .iter()
        .filter(|f| f.id.starts_with(GAP_FINDING_PREFIX))
        .filter(|f| f.lifecycle != FindingLifecycle::Resolved && !live_ids.contains(&f.id))
        .map(|f| f.id.clone())
        .collect();
    GapFindingPlan {
        raise: raise_findings,
        resolve,
    }
}

fn apply_plan(data: &mut StoreData, plan: GapFindingPlan) -> GapFindingChanges {
    let changes = GapFindingChanges {
        raised: plan.raise.len(),
        resolved: plan.resolve.len(),
    };
    for finding in plan.raise {
        data.findings.retain(|f| f.id != finding.id);
        data.findings.insert(0, finding);
    }
    for finding in &mut data.findings {
        if plan.resolve.contains(&finding.id) {
            finding.lifecycle = FindingLifecycle::Resolved;
        }
    }
    changes
}

/// Raises a Finding for every stream whose gap is older than `after_s` and resolves the Findings
/// of streams that have since been filled in or explained.
pub(crate) fn reconcile_gap_findings(
    data: &mut StoreData,
    now: Timestamp,
    after_s: i64,
) -> GapFindingChanges {
    let plan = plan_gap_findings(data, now, after_s);
    apply_plan(data, plan)
}

impl AppState {
    /// The organisation setting: seconds a gap may stay open before it becomes a Finding.
    pub(crate) fn gap_finding_after_s(&self) -> i64 {
        i64::from(self.defaults.config.telemetry.gap_finding_after_s)
    }

    pub(crate) async fn sweep_gap_findings(&self, now: Timestamp) {
        let after_s = self.gap_finding_after_s();
        let nothing_due = {
            let guard = self.inner.read().await;
            let plan = plan_gap_findings(&guard, now, after_s);
            plan.raise.is_empty() && plan.resolve.is_empty()
        };
        if nothing_due {
            return;
        }
        let mut guard = self.inner.write().await;
        let before = guard.findings.clone();
        if !reconcile_gap_findings(&mut guard, now, after_s).any() {
            return;
        }
        if let Err(err) = self.persist_store(&guard) {
            tracing::error!(code = %err.code, "could not save telemetry gap findings");
            guard.findings = before;
            return;
        }
        drop(guard);
        self.bump_revision(grdr_proto::common::CollectionKind::Findings);
    }
}

/// Re-checks open gaps on a timer, because a device that stopped reporting never triggers it.
pub(crate) async fn run_gap_finding_sweep(state: AppState) {
    let interval_s = state.limits.server.ingest.gap_sweep_interval_s.max(1);
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_s));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        state.sweep_gap_findings(Timestamp::now()).await;
    }
}
