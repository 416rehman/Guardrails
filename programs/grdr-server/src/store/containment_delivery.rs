// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What a device receives and confirms, and the sweep that expires records and raises a Finding
//! for a record no device confirmed within `kill_delivery_max_s` (design/18, D-30).

use std::collections::BTreeSet;
use std::time::Duration;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::{
    AuditEntry, CodedError, ContainmentAck, ContainmentDeviceAck, ContainmentRecord,
    ContainmentState, Finding, FindingClass, FindingLifecycle, FindingSeverity, KillScope,
};
use grdr_proto::common::CollectionKind;

use super::{AppState, StoreData};

const SWEEP_AGENT: &str = "grdr-server";

/// The records of `org_id` that apply to `device_id` now, each carrying only this device's own
/// confirmation so a reply never lists the rest of the fleet.
pub(super) fn records_for_device(
    guard: &StoreData,
    org_id: &str,
    device_id: &str,
    now: Timestamp,
) -> Vec<ContainmentRecord> {
    let sessions = device_sessions(guard, org_id, device_id, now);
    let session_ids: Vec<&str> = sessions.iter().map(String::as_str).collect();
    guard
        .containments_for(org_id)
        .iter()
        .filter(|record| record.applies_to_device(device_id, &session_ids, now))
        .map(|record| {
            let mut sent = record.clone();
            sent.device_acks.retain(|ack| ack.device_id == device_id);
            sent
        })
        .collect()
}

/// Records the confirmations a device sent. Returns the records that changed.
pub(super) fn apply_acks(
    guard: &mut StoreData,
    org_id: &str,
    device_id: &str,
    acks: &[ContainmentAck],
    now: Timestamp,
) -> Vec<ContainmentRecord> {
    let sessions = device_sessions(guard, org_id, device_id, now);
    let session_ids: Vec<&str> = sessions.iter().map(String::as_str).collect();
    let Some(records) = guard.containments_by_org.get_mut(org_id) else {
        return Vec::new();
    };
    let mut changed = Vec::new();
    for ack in acks {
        let Some(record) = records.iter_mut().find(|record| record.id == ack.record_id) else {
            continue;
        };
        if !record.applies_to_device(device_id, &session_ids, now)
            || record.is_acknowledged_by(device_id)
        {
            continue;
        }
        let enforced_at = ack.enforced_at.min(now);
        record.device_acks.push(ContainmentDeviceAck {
            device_id: device_id.to_owned(),
            enforced_at,
        });
        if record.state == ContainmentState::Pending {
            record.state = ContainmentState::InForce { enforced_at };
        }
        changed.push(record.clone());
    }
    changed
}

/// The sessions the server has seen on `device_id`, looked up only while the organisation holds a
/// session record, so a check-in costs nothing extra otherwise.
fn device_sessions(
    guard: &StoreData,
    org_id: &str,
    device_id: &str,
    now: Timestamp,
) -> BTreeSet<String> {
    let holds_session_record = guard
        .containments_for(org_id)
        .iter()
        .any(|record| record.scope == KillScope::Session && record.is_enforcing(now));
    if !holds_session_record {
        return BTreeSet::new();
    }
    guard
        .attempts
        .iter()
        .filter(|attempt| attempt.device_id == device_id)
        .map(|attempt| attempt.session_id.clone())
        .collect()
}

fn session_devices(guard: &StoreData, session_id: &str) -> BTreeSet<String> {
    guard
        .attempts
        .iter()
        .filter(|attempt| attempt.session_id == session_id)
        .map(|attempt| attempt.device_id.clone())
        .collect()
}

/// The devices of `org_id` that must confirm `record`.
fn expected_devices(guard: &StoreData, org_id: &str, record: &ContainmentRecord) -> Vec<String> {
    let in_org = |device_id: &String| guard.org_for_device(device_id) == org_id;
    match record.scope {
        KillScope::Organisation => guard
            .devices
            .iter()
            .map(|d| d.id.clone())
            .filter(in_org)
            .collect(),
        KillScope::Device if record.target_id == "*" => guard
            .devices
            .iter()
            .map(|d| d.id.clone())
            .filter(in_org)
            .collect(),
        KillScope::Device => vec![record.target_id.clone()],
        KillScope::Session => session_devices(guard, &record.target_id)
            .into_iter()
            .filter(in_org)
            .collect(),
    }
}

fn delivery_finding(
    guard: &StoreData,
    record: &ContainmentRecord,
    device_id: &str,
    waited_s: i64,
    now: Timestamp,
) -> Finding {
    let device_name = guard
        .devices
        .iter()
        .find(|device| device.id == device_id)
        .map_or_else(|| device_id.to_owned(), |device| device.hostname.clone());
    Finding {
        id: delivery_finding_id(&record.id, device_id),
        session_id: if record.scope == KillScope::Session {
            record.target_id.clone()
        } else {
            String::new()
        },
        device_id: device_id.to_owned(),
        device_name,
        agent_name: SWEEP_AGENT.to_owned(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: "A containment record has not reached this device".to_owned(),
        summary: format!(
            "The {} on {} `{}` ({}) is still pending after {waited_s} seconds: the device has not confirmed it.",
            record.action.as_str(),
            record.scope.as_str(),
            record.target_id,
            record.id,
        ),
        target: record.id.clone(),
        detected_at: now,
    }
}

fn delivery_finding_id(record_id: &str, device_id: &str) -> String {
    format!("fnd_cnt_{record_id}_{device_id}")
}

impl AppState {
    /// How often the sweep runs: the delivery target, so expiry never lags the target by more.
    pub(crate) fn containment_sweep_interval(&self) -> Duration {
        Duration::from_secs(self.limits.uplink.schedule.kill_delivery_target_s)
    }

    /// Moves records past their expiry time to `expired` and raises one Finding per device that
    /// has not confirmed a record within `kill_delivery_max_s`. Each change is audited.
    pub(crate) async fn sweep_containments(&self, now: Timestamp) -> Result<(), CodedError> {
        if !self.holds_store_writer() {
            return Ok(());
        }
        let max_wait_s =
            i64::try_from(self.limits.uplink.schedule.kill_delivery_max_s).unwrap_or(i64::MAX);
        let mut guard = self.inner.write().await;
        let mut expired: Vec<(String, ContainmentRecord)> = Vec::new();
        let mut findings: Vec<Finding> = Vec::new();
        let orgs: Vec<String> = guard.containments_by_org.keys().cloned().collect();
        for org_id in orgs {
            let overdue =
                expire_and_collect_overdue(&mut guard, &org_id, now, max_wait_s, &mut expired);
            for (record, waited_s) in overdue {
                for device_id in expected_devices(&guard, &org_id, &record) {
                    let finding_id = delivery_finding_id(&record.id, &device_id);
                    let known = guard
                        .findings
                        .iter()
                        .chain(&findings)
                        .any(|f| f.id == finding_id);
                    if !known && !record.is_acknowledged_by(&device_id) {
                        findings.push(delivery_finding(&guard, &record, &device_id, waited_s, now));
                    }
                }
            }
        }
        if expired.is_empty() && findings.is_empty() {
            return Ok(());
        }
        for (org_id, record) in &expired {
            guard.audit.insert(0, expiry_audit(org_id, record, now));
        }
        let raised: Vec<(String, Finding)> = findings
            .iter()
            .map(|finding| {
                (
                    guard.org_for_device(&finding.device_id).to_owned(),
                    finding.clone(),
                )
            })
            .collect();
        for finding in findings.into_iter().rev() {
            guard.findings.insert(0, finding);
        }
        self.persist_store(&guard)?;
        drop(guard);
        self.publish_sweep(&expired, &raised);
        Ok(())
    }

    fn publish_sweep(&self, expired: &[(String, ContainmentRecord)], raised: &[(String, Finding)]) {
        self.bump_revision(CollectionKind::Containments);
        self.bump_revision(CollectionKind::AuditEvents);
        if !raised.is_empty() {
            self.bump_revision(CollectionKind::Findings);
        }
        for (org_id, record) in expired {
            self.announce_containment(org_id, record);
        }
        for (org_id, finding) in raised {
            self.emit_live(
                org_id,
                crate::access::perm::FINDING_READ,
                "finding.opened",
                format!(
                    "Containment {} has not reached device {}",
                    finding.target, finding.device_id
                ),
                None,
            );
        }
    }

    /// Applies the confirmations of a device check-in while the caller holds the store.
    pub(super) fn confirm_containments(
        &self,
        guard: &mut StoreData,
        org_id: &str,
        device_id: &str,
        acks: &[ContainmentAck],
        now: Timestamp,
    ) -> Result<Vec<ContainmentRecord>, CodedError> {
        let confirmed = apply_acks(guard, org_id, device_id, acks, now);
        if confirmed.is_empty() {
            return Ok(confirmed);
        }
        for record in &confirmed {
            guard.audit.insert(
                0,
                AuditEntry {
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "containment.confirmed".into(),
                    actor: device_id.to_owned(),
                    summary: format!(
                        "Device {device_id} confirmed {} on {} `{}` ({})",
                        record.action.as_str(),
                        record.scope.as_str(),
                        record.target_id,
                        record.id
                    ),
                    target: record.id.clone(),
                    org_id: Some(org_id.to_owned()),
                },
            );
        }
        self.persist_store(guard)?;
        self.bump_revision(CollectionKind::Containments);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(confirmed)
    }
}

/// Expires the organisation's records that reached their time, pushing each onto `expired`, and
/// returns the records that have been open longer than `max_wait_s` with how long, for the
/// caller to check which devices have not confirmed them.
fn expire_and_collect_overdue(
    guard: &mut StoreData,
    org_id: &str,
    now: Timestamp,
    max_wait_s: i64,
    expired: &mut Vec<(String, ContainmentRecord)>,
) -> Vec<(ContainmentRecord, i64)> {
    let Some(records) = guard.containments_by_org.get_mut(org_id) else {
        return Vec::new();
    };
    let mut overdue = Vec::new();
    for record in records.iter_mut() {
        if record.is_expired_at(now) {
            record.state = ContainmentState::Expired { expired_at: now };
            expired.push((org_id.to_owned(), record.clone()));
        } else if record.is_enforcing(now) {
            let waited_s = now.as_second().saturating_sub(record.issued_at.as_second());
            if waited_s > max_wait_s {
                overdue.push((record.clone(), waited_s));
            }
        }
    }
    overdue
}

fn expiry_audit(org_id: &str, record: &ContainmentRecord, now: Timestamp) -> AuditEntry {
    AuditEntry {
        policy_change: None,
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: now,
        kind: "containment.expired".into(),
        actor: SWEEP_AGENT.to_owned(),
        summary: format!(
            "{} on {} `{}` ({}) reached its expiry time",
            record.action.as_str(),
            record.scope.as_str(),
            record.target_id,
            record.id
        ),
        target: record.id.clone(),
        org_id: Some(org_id.to_owned()),
    }
}

/// Runs the sweep every `containment_sweep_interval` for the life of the server.
pub(crate) async fn run_containment_sweep(state: AppState) {
    let mut interval = tokio::time::interval(state.containment_sweep_interval());
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if let Err(err) = state.sweep_containments(Timestamp::now()).await {
            tracing::warn!(code = %err.code, message = %err.message, "Containment sweep failed");
        }
    }
}
