// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the daemon reports about itself: the health summary and the sensor coverage it shows and
//! records.

use std::sync::atomic::Ordering;

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity, KillSwitchState};
use grdr_wire::messages::{DaemonHealthSummary, WireEnforcementMode};

use crate::state::{DaemonState, UplinkState, now_wall};
use crate::status_projection::applied_policy;
use crate::supervisor::SupervisedChild;
use crate::supervisor::bundle_delivery::ENGINE_POLICY_BEHIND;

/// The build version the daemon reports in its health summary and to the server.
pub(crate) const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) struct ManagedHookFinding<'a> {
    pub(crate) dedup_key: Option<&'a str>,
    pub(crate) agent_name: &'a str,
    pub(crate) class: FindingClass,
    pub(crate) finding_class_other: Option<String>,
    pub(crate) severity: FindingSeverity,
    pub(crate) title: &'static str,
    pub(crate) summary: String,
    pub(crate) target: String,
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
        } else if !guard.managed_hooks_degraded_reason.is_empty() {
            guard.managed_hooks_degraded_reason.clone()
        } else {
            engine_partial
                .or_else(|| guard.sandbox_partial_reason.clone())
                .unwrap_or_default()
        };
        let policy = applied_policy(&guard);
        DaemonHealthSummary {
            pid: std::process::id(),
            enforcement_mode: WireEnforcementMode::from_model(policy.strictest_mode) as i32,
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
            daemon_version: Some(DAEMON_VERSION.to_owned()),
            stale_bundle: engine_alive.then_some(engine_behind),
            active_pack_ids: policy.pack_ids,
        }
    }

    pub(crate) fn set_managed_hooks_degraded(&self, reason: String) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.managed_hooks_degraded_reason = reason;
        }
    }

    pub(crate) fn retain_managed_hook_issues(
        &self,
        active_keys: &std::collections::BTreeSet<String>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard
                .recorded_managed_hook_issues
                .retain(|key| active_keys.contains(key));
        }
    }

    pub(crate) fn record_managed_hook_finding(&self, spec: ManagedHookFinding<'_>) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if let Some(key) = spec.dedup_key
            && guard.recorded_managed_hook_issues.contains(key)
        {
            return;
        }
        let finding = Finding {
            id: format!("find-mhooks-{}", uuid::Uuid::now_v7().simple()),
            session_id: String::new(),
            device_id: guard.device_id.clone(),
            device_name: guard.hostname.clone(),
            agent_name: spec.agent_name.to_owned(),
            class: spec.class,
            finding_class_other: spec.finding_class_other,
            severity: spec.severity,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: spec.title.to_owned(),
            summary: spec.summary,
            target: spec.target,
            detected_at: now_wall(),
        };
        match crate::engine_snapshot::append_daemon_finding(
            &guard.state_dir,
            guard.dir_trust,
            &finding,
        ) {
            Ok(()) => {
                if let Some(key) = spec.dedup_key {
                    guard.recorded_managed_hook_issues.insert(key.to_owned());
                }
            }
            Err(err) => {
                guard.persistence_errors = guard.persistence_errors.saturating_add(1);
                tracing::warn!(error = %err, title = spec.title, "managed hook finding not recorded");
            }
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
    use grdr_model::eval::essentials_pack;
    use grdr_model::{InstallProfile, Mode, PolicyPack};

    use super::*;

    fn state(tag: &str) -> (std::path::PathBuf, DaemonState) {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-health-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state");
        (base, state)
    }

    fn pack_with_rule_modes(id: &str, modes: &[Mode], enabled: bool) -> PolicyPack {
        let mut pack = essentials_pack();
        pack.id = id.to_owned();
        pack.rules.truncate(modes.len());
        for (index, (rule, mode)) in pack.rules.iter_mut().zip(modes).enumerate() {
            rule.id = format!("{id}.rule-{index}");
            rule.mode = *mode;
            rule.enabled = enabled;
            rule.locked = false;
        }
        pack
    }

    fn essentials_all(mode: Mode, enabled: bool) -> PolicyPack {
        let mut pack = essentials_pack();
        for rule in &mut pack.rules {
            rule.mode = mode;
            rule.enabled = enabled;
            rule.locked = false;
        }
        pack
    }

    fn reported_mode(state: &DaemonState) -> i32 {
        state.health_summary().enforcement_mode
    }

    #[test]
    fn refused_session_claims_degrade_health() {
        let reason = local_identity_degraded_reason(2).unwrap_or_default();
        assert!(reason.contains("session-owners-full:2"), "{reason}");
    }

    #[test]
    fn health_reports_the_build_version_of_the_daemon() {
        let (base, state) = state("version");
        assert_eq!(
            state.health_summary().daemon_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn health_leaves_bundle_staleness_unreported_while_no_engine_runs() {
        let (base, state) = state("stale-none");
        let health = state.health_summary();
        assert!(!health.engine_alive);
        assert_eq!(health.stale_bundle, None);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_device_with_no_delivered_pack_applies_essentials_alone() {
        let (base, state) = state("essentials");
        let essentials = essentials_pack();
        let health = state.health_summary();
        assert_eq!(health.active_pack_ids, vec![essentials.id.clone()]);
        let strictest = essentials
            .rules
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| rule.mode)
            .max()
            .expect("essentials has rules");
        assert_eq!(
            health.enforcement_mode,
            WireEnforcementMode::from_model(strictest) as i32
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn delivered_packs_are_listed_once_beside_essentials() {
        let (base, state) = state("packs");
        let essentials_id = essentials_pack().id;
        state.inner.lock().expect("state").packs = vec![
            pack_with_rule_modes("org.team", &[Mode::Watch], true),
            pack_with_rule_modes("org.team", &[Mode::Watch], true),
            pack_with_rule_modes("org.audit", &[Mode::Off], true),
        ];
        let mut expected = vec![essentials_id, "org.team".to_owned(), "org.audit".to_owned()];
        expected.sort();
        assert_eq!(state.health_summary().active_pack_ids, expected);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn the_reported_mode_is_the_strictest_rule_in_effect() {
        let (base, state) = state("mode");
        state.inner.lock().expect("state").packs = vec![essentials_all(Mode::Off, true)];
        assert_eq!(reported_mode(&state), WireEnforcementMode::Off as i32);

        state.inner.lock().expect("state").packs = vec![
            essentials_all(Mode::Off, true),
            pack_with_rule_modes("org.team", &[Mode::Watch, Mode::Ask], true),
        ];
        assert_eq!(reported_mode(&state), WireEnforcementMode::Ask as i32);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_disabled_rule_does_not_raise_the_reported_mode() {
        let (base, state) = state("disabled");
        state.inner.lock().expect("state").packs = vec![
            essentials_all(Mode::Off, true),
            pack_with_rule_modes("org.team", &[Mode::Block], false),
        ];
        assert_eq!(reported_mode(&state), WireEnforcementMode::Off as i32);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_rule_the_floor_forces_reports_block() {
        let (base, state) = state("forced");
        let forced_rule = essentials_pack().rules[0].id.clone();
        {
            let mut guard = state.inner.lock().expect("state");
            guard.packs = vec![essentials_all(Mode::Off, true)];
            guard.forced_deny_rule_ids.insert(forced_rule);
        }
        assert_eq!(reported_mode(&state), WireEnforcementMode::Block as i32);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_daemon_that_cannot_read_its_state_reports_no_figures() {
        let (base, state) = state("poisoned");
        std::thread::scope(|scope| {
            let _ = scope
                .spawn(|| {
                    let _held = state.inner.lock();
                    panic!("poison the state lock");
                })
                .join();
        });
        let health = state.health_summary();
        assert_eq!(health.daemon_version, None);
        assert_eq!(health.stale_bundle, None);
        assert!(health.active_pack_ids.is_empty());
        assert_eq!(
            health.enforcement_mode,
            WireEnforcementMode::Unspecified as i32
        );
        let _ = std::fs::remove_dir_all(base);
    }
}
