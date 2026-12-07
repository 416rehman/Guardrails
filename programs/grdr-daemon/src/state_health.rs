// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the daemon reports about itself: the health summary and the sensor coverage it shows and
//! records.

use std::sync::atomic::Ordering;

use grdr_model::KillSwitchState;
use grdr_wire::messages::{DaemonHealthSummary, WireEnforcementMode};

use crate::state::{DaemonState, UplinkState, now_wall};
use crate::supervisor::SupervisedChild;
use crate::supervisor::bundle_delivery::ENGINE_POLICY_BEHIND;
use crate::types::DaemonLifecycle;

pub(crate) const ENGINE_BINARY_MISSING_REASON: &str = "GRDR-DAEM-0005: engine-binary-missing";

/// Mark Protected daemon health/status as degraded when `grdr-engine` could not be resolved.
pub(crate) fn mark_engine_binary_missing(state: &DaemonState) {
    tracing::error!(
        code = "GRDR-DAEM-0005",
        "grdr-engine worker binary missing in protected profile"
    );
    if let Ok(mut guard) = state.inner.lock()
        && !guard.lifecycle.is_recovery()
    {
        guard.lifecycle = DaemonLifecycle::Degraded;
        if guard.degraded_reason.is_empty() {
            guard.degraded_reason = ENGINE_BINARY_MISSING_REASON.to_owned();
        }
    }
}

/// Where the daemon cannot judge local callers as configured: refused session claims, Microsoft
/// signatures trusted without a revocation check, or no answer about Administrator accounts.
fn local_identity_degraded_reason(refused_session_claims: u64) -> Option<String> {
    #[cfg(windows)]
    let revocation_downgrades = grdr_peer_os::tcb_revocation_downgrades();
    #[cfg(not(windows))]
    let revocation_downgrades = 0_u64;
    let mut parts = Vec::new();
    if refused_session_claims > 0 {
        parts.push(format!("session-owners-full:{refused_session_claims}"));
    }
    if revocation_downgrades > 0 {
        parts.push(format!("tcb-revocation-unchecked:{revocation_downgrades}"));
    }
    if crate::admin_accounts::administrator_sids_unavailable() {
        parts.push("administrator-accounts-unavailable".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

impl DaemonState {
    #[must_use]
    pub fn health_summary(&self) -> DaemonHealthSummary {
        let daemon_epoch = self.inner.lock().map_or(0, |g| g.epoch);
        let push_in_progress = self.bundle_push_in_progress();
        let (engine_alive, rss_bytes, engine_partial, engine_behind) = self
            .engine
            .lock()
            .ok()
            .and_then(|g| {
                g.child.as_ref().map(|c| {
                    (
                        c.is_healthy(),
                        c.last_rss_bytes,
                        c.sandbox_partial_reason.clone(),
                        !push_in_progress && c.is_healthy() && c.owes_bundle(daemon_epoch),
                    )
                })
            })
            .unwrap_or((false, 0, None, false));
        let uplink_child_alive = self
            .uplink_child
            .lock()
            .ok()
            .is_some_and(|g| g.child.as_ref().is_some_and(SupervisedChild::is_healthy));
        let updater_alive = self
            .updater_child
            .lock()
            .ok()
            .is_some_and(|g| g.child.as_ref().is_some_and(SupervisedChild::is_healthy));
        let Ok(guard) = self.inner.lock() else {
            return DaemonHealthSummary::default();
        };
        let uplink_alive =
            uplink_child_alive || matches!(guard.uplink, UplinkState::Connected { .. });
        let floor_digest = format!("{}:{}", guard.floor.digest_hex, guard.floor.epoch);
        let drops = self.ipc_drops.load(Ordering::Relaxed);
        let degraded_reason = if let Some(recovery) = guard.lifecycle.recovery_reason_string() {
            if guard.degraded_reason.is_empty() || guard.degraded_reason.starts_with(&recovery) {
                recovery
            } else {
                format!("{recovery}; {}", guard.degraded_reason)
            }
        } else if !guard.degraded_reason.is_empty() {
            guard.degraded_reason.clone()
        } else if engine_behind {
            ENGINE_POLICY_BEHIND.to_string()
        } else if drops > 0 {
            format!("overload:ipc-drops={drops}")
        } else if guard.persistence_errors > 0 {
            format!("audit-persistence-fault:{}", guard.persistence_errors)
        } else if let Some(reason) =
            local_identity_degraded_reason(guard.session_owners.refused_claims())
        {
            reason
        } else if let Some(reason) = crate::sensor_health::degraded_reason(&guard.sensors) {
            reason
        } else if !guard.org_intel_degraded_reason.is_empty() {
            guard.org_intel_degraded_reason.clone()
        } else {
            engine_partial
                .or_else(|| guard.sandbox_partial_reason.clone())
                .unwrap_or_default()
        };
        DaemonHealthSummary {
            pid: std::process::id(),
            enforcement_mode: WireEnforcementMode::Block as i32,
            degraded_reason,
            floor_digest,
            engine_alive,
            uplink_alive,
            updater_alive,
            spool_bytes: guard.spool.total_bytes(),
            gap_count: u64::try_from(guard.spool.gap_records().len()).unwrap_or(0),
            rss_bytes,
            receipts_total: guard.receipts_total,
            kill_switch_active: !matches!(guard.kill_switch, KillSwitchState::Inactive),
        }
    }

    /// Show the latest sensor coverage and record one coverage-gap finding per gap. A gap counts as
    /// recorded only once its finding is written; a failed write is counted in
    /// `persistence_errors` and retried on the next tick.
    pub(crate) fn publish_sensor_reports(&self, reports: Vec<crate::sensor_health::SensorReport>) {
        let Ok(mut guard) = self.inner.lock() else {
            tracing::error!("daemon state lock poisoned; sensor coverage not published");
            return;
        };
        let mut reports: Vec<_> = reports
            .into_iter()
            .map(crate::sensor_health::scrub_report)
            .collect();
        reports.extend(guard.endpoint_gaps.iter().cloned());
        let now = now_wall();
        let pending: Vec<_> =
            crate::sensor_health::unrecorded_gaps(&guard.recorded_sensor_gaps, &reports)
                .into_iter()
                .cloned()
                .collect();
        for gap in pending {
            let written = crate::sensor_health::coverage_finding(
                &gap,
                &guard.device_id,
                &guard.hostname,
                now,
            )
            .map(|finding| {
                crate::engine_snapshot::append_daemon_finding(
                    &guard.state_dir,
                    guard.dir_trust,
                    &finding,
                )
            });
            match written {
                Some(Ok(())) => {
                    guard
                        .recorded_sensor_gaps
                        .retain(|done| done.source != gap.source);
                    guard.recorded_sensor_gaps.push(gap);
                }
                Some(Err(err)) => {
                    guard.persistence_errors = guard.persistence_errors.saturating_add(1);
                    tracing::warn!(error = %err, source = %gap.source, "sensor coverage finding not recorded");
                }
                None => {}
            }
        }
        guard
            .recorded_sensor_gaps
            .retain(|done| reports.iter().any(|current| current.same_condition(done)));
        guard.sensors = reports;
    }

    /// Keep a listener-setup gap in Status for the life of the daemon: later sensor ticks replace
    /// the sensor reports but not this one.
    #[cfg(unix)]
    pub(crate) fn report_endpoint_gap(&self, gap: crate::sensor_health::SensorReport) {
        let sensors = {
            let Ok(mut guard) = self.inner.lock() else {
                tracing::error!("daemon state lock poisoned; endpoint gap not published");
                return;
            };
            guard
                .endpoint_gaps
                .retain(|known| known.source != gap.source);
            guard.endpoint_gaps.push(gap);
            let endpoint_gaps = &guard.endpoint_gaps;
            guard
                .sensors
                .iter()
                .filter(|report| endpoint_gaps.iter().all(|g| g.source != report.source))
                .cloned()
                .collect::<Vec<_>>()
        };
        self.publish_sensor_reports(sensors);
    }

    pub(crate) fn record_sensor_findings(&self, findings: &[grdr_model::Finding]) {
        if findings.is_empty() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            tracing::error!("daemon state lock poisoned; sensor findings not recorded");
            return;
        };
        for finding in findings {
            if let Err(err) = crate::engine_snapshot::append_daemon_finding(
                &guard.state_dir,
                guard.dir_trust,
                finding,
            ) {
                guard.persistence_errors = guard.persistence_errors.saturating_add(1);
                tracing::warn!(
                    error = %err,
                    finding_id = %finding.id,
                    "sensor finding not recorded"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_session_claims_degrade_health() {
        let reason = local_identity_degraded_reason(2).unwrap_or_default();
        assert!(reason.contains("session-owners-full:2"), "{reason}");
    }

    #[test]
    fn missing_engine_in_protected_profile_marks_health_degraded() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-missing-engine-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        grdr_peer_os::fs_open::create_private_dir_all(&data_dir).expect("create data dir");
        grdr_peer_os::fs_open::create_private_dir_all(&state_dir).expect("create state dir");
        let state = DaemonState::initialize(data_dir, state_dir, grdr_model::InstallProfile::User)
            .expect("initialize daemon state");
        mark_engine_binary_missing(&state);
        let summary = state.health_summary();
        assert_eq!(summary.degraded_reason, ENGINE_BINARY_MISSING_REASON);
        assert!(!summary.engine_alive);
        let _ = std::fs::remove_dir_all(&root);
    }
}
