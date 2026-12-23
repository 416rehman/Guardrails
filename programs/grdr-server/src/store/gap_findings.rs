// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Findings for telemetry that stays missing: one per (device, epoch, lane) whose oldest open
//! gap has waited longer than the organisation's setting.

use std::collections::{BTreeSet, HashMap};

use grdr_crypto::sha256_hex;
use grdr_model::{
    Device, Finding, FindingClass, FindingLifecycle, FindingSeverity, TelemetryGapSummary,
    TelemetryLane,
};
use jiff::{Timestamp, ToSpan as _};

use super::{AppState, StoreData};

const GAP_FINDING_PREFIX: &str = "fnd_gap_";
const MAX_NAMED_RANGES: usize = 8;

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

fn format_missing_ranges(missing: &[&TelemetryGapSummary]) -> String {
    let mut parts: Vec<String> = missing
        .iter()
        .take(MAX_NAMED_RANGES)
        .map(|gap| {
            if gap.start_seq == gap.end_seq {
                gap.start_seq.to_string()
            } else {
                format!("{} to {}", gap.start_seq, gap.end_seq)
            }
        })
        .collect();
    let hidden = missing.len().saturating_sub(MAX_NAMED_RANGES);
    if hidden > 0 {
        parts.push(format!("and {hidden} more range(s)"));
    }
    let noun = if matches!(missing, [only] if only.start_seq == only.end_seq) {
        "Record"
    } else {
        "Records"
    };
    format!("{noun} {}", parts.join(", "))
}

fn raise(device: &Device, epoch: u64, lane: TelemetryLane, now: Timestamp) -> Finding {
    let mut missing: Vec<&TelemetryGapSummary> = device
        .telemetry
        .gaps
        .iter()
        .filter(|gap| gap.is_open() && gap.epoch == epoch && gap.lane == lane)
        .collect();
    missing.sort_by_key(|gap| gap.start_seq);
    let summary = format!(
        "{} of the {} lane never arrived and the machine has not said why.",
        format_missing_ranges(&missing),
        lane.as_str()
    );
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
        summary,
        target: format!("{}/{epoch}/{}", device.id, lane.as_str()),
        detected_at: now,
    }
}

fn plan_gap_findings(
    data: &StoreData,
    device_filter: Option<&str>,
    now: Timestamp,
    after_s: i64,
) -> GapFindingPlan {
    let gap_index: HashMap<&str, &Finding> = data
        .findings
        .iter()
        .filter(|f| {
            f.id.starts_with(GAP_FINDING_PREFIX) && device_filter.is_none_or(|id| f.device_id == id)
        })
        .map(|f| (f.id.as_str(), f))
        .collect();
    let mut live_ids = BTreeSet::new();
    let mut raise_findings = Vec::new();
    for device in data
        .devices
        .iter()
        .filter(|d| device_filter.is_none_or(|id| d.id == id))
    {
        for (epoch, lane) in aged_streams(device, now, after_s) {
            let id = finding_id(&device.id, epoch, lane);
            let current = gap_index.get(id.as_str()).copied();
            if current.is_none_or(|f| f.lifecycle == FindingLifecycle::Resolved) {
                raise_findings.push(raise(device, epoch, lane, now));
            }
            live_ids.insert(id);
        }
    }
    let resolve = gap_index
        .values()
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
    let mut positions: HashMap<String, usize> = data
        .findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.id.starts_with(GAP_FINDING_PREFIX))
        .map(|(idx, f)| (f.id.clone(), idx))
        .collect();
    for finding in plan.raise {
        if let Some(&idx) = positions.get(&finding.id)
            && let Some(existing) = data.findings.get_mut(idx)
        {
            existing.lifecycle = FindingLifecycle::Open;
            existing.title = finding.title;
            existing.summary = finding.summary;
            existing.device_name = finding.device_name;
            existing.detected_at = finding.detected_at;
        } else {
            data.findings.insert(0, finding);
            for pos in positions.values_mut() {
                *pos = pos.saturating_add(1);
            }
            if let Some(first) = data.findings.first() {
                positions.insert(first.id.clone(), 0);
            }
        }
    }
    for id in plan.resolve {
        if let Some(&idx) = positions.get(&id)
            && let Some(existing) = data.findings.get_mut(idx)
        {
            existing.lifecycle = FindingLifecycle::Resolved;
        }
    }
    changes
}

/// Reconciles gap findings for one device after it reports a batch.
pub(crate) fn reconcile_device_gap_findings(
    data: &mut StoreData,
    device_id: &str,
    now: Timestamp,
    after_s: i64,
) -> GapFindingChanges {
    let plan = plan_gap_findings(data, Some(device_id), now, after_s);
    apply_plan(data, plan)
}

/// Raises a Finding for every stream whose gap is older than `after_s` and resolves the Findings
/// of streams that have since been filled in or explained.
pub(crate) fn reconcile_gap_findings(
    data: &mut StoreData,
    now: Timestamp,
    after_s: i64,
) -> GapFindingChanges {
    let plan = plan_gap_findings(data, None, now, after_s);
    apply_plan(data, plan)
}

impl AppState {
    /// The organisation setting: seconds a gap may stay open before it becomes a Finding.
    pub(crate) fn gap_finding_after_s(&self) -> i64 {
        i64::from(self.defaults.config.telemetry.gap_finding_after_s)
    }

    pub(crate) async fn sweep_gap_findings(&self, now: Timestamp) {
        if !self.holds_store_writer() {
            return;
        }
        let after_s = self.gap_finding_after_s();
        let nothing_due = {
            let guard = self.inner.read().await;
            let plan = plan_gap_findings(&guard, None, now, after_s);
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
