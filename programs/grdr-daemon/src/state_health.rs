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

impl DaemonState {
    #[must_use]
    pub fn health_summary(&self) -> DaemonHealthSummary {
        let (engine_alive, rss_bytes, engine_partial) = self
            .engine
            .lock()
            .ok()
            .and_then(|g| {
                g.child.as_ref().map(|c| {
                    (
                        c.is_healthy(),
                        c.last_rss_bytes,
                        c.sandbox_partial_reason.clone(),
                    )
                })
            })
            .unwrap_or((false, 0, None));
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
        } else if drops > 0 {
            format!("overload:ipc-drops={drops}")
        } else if guard.persistence_errors > 0 {
            format!("audit-persistence-fault:{}", guard.persistence_errors)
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
        let mut reports = reports;
        reports.extend(guard.endpoint_gaps.iter().cloned());
        let now = now_wall();
        let pending: Vec<_> =
            crate::sensor_health::unrecorded_gaps(&guard.recorded_sensor_gaps, &reports)
                .into_iter()
                .cloned()
                .collect();
        for gap in pending {
            let written = gap
                .coverage_finding(&guard.device_id, &guard.hostname, now)
                .map(|finding| {
                    crate::engine_snapshot::append_daemon_finding(&guard.state_dir, &finding)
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

    #[cfg(target_os = "linux")]
    pub(crate) fn record_sensor_findings(&self, findings: &[grdr_model::Finding]) {
        if findings.is_empty() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            tracing::error!("daemon state lock poisoned; sensor findings not recorded");
            return;
        };
        for finding in findings {
            if let Err(err) =
                crate::engine_snapshot::append_daemon_finding(&guard.state_dir, finding)
            {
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
