// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What a device receives and confirms, and the sweep that expires records and raises a Finding
//! for a record no device confirmed within `kill_delivery_max_s` (design/18, D-30).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::error::{CODE_CONFLICT, CODE_STORE_IO};
use grdr_model::{
    AuditEntry, CodedError, ContainmentAck, ContainmentDeviceAck, ContainmentRecord,
    ContainmentState, Finding, FindingClass, FindingLifecycle, FindingSeverity, KillScope,
};
use grdr_proto::common::CollectionKind;

use super::surfaces_exports::{OutboxMode, org_owns_device};
use super::{AppState, MAX_RETAINED_EVENTS, StoreData};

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
) -> Result<Vec<ContainmentRecord>, CodedError> {
    if acks.is_empty() {
        return Ok(Vec::new());
    }
    let max_record_acks = grdr_model::proto_conv::containment_limits()
        .map_err(|err| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Could not load containment limits: {err}"),
                "Fix contracts/limits.toml before processing containment confirmations.",
            )
        })?
        .max_record_acks;
    let sessions = device_sessions(guard, org_id, device_id, now);
    let session_ids: Vec<&str> = sessions.iter().map(String::as_str).collect();
    let Some(records) = guard.containments_by_org.get_mut(org_id) else {
        return Ok(Vec::new());
    };
    let open_index: BTreeMap<String, usize> = records
        .iter()
        .enumerate()
        .filter(|(_, record)| record.state.is_open())
        .map(|(idx, record)| (record.id.clone(), idx))
        .collect();
    let mut seen_ids = BTreeSet::new();
    let mut changed = Vec::new();
    for ack in acks {
        if !seen_ids.insert(ack.record_id.as_str()) {
            continue;
        }
        let Some(&idx) = open_index.get(ack.record_id.as_str()) else {
            continue;
        };
        let Some(record) = records.get_mut(idx) else {
            continue;
        };
        if !record.applies_to_device(device_id, &session_ids, now)
            || record.is_acknowledged_by(device_id)
        {
            continue;
        }
        if record.device_acks.len() >= max_record_acks {
            return Err(CodedError::new(
                CODE_CONFLICT,
                format!(
                    "Containment record `{}` reached its {max_record_acks} acknowledgement limit.",
                    record.id
                ),
                "Raise model.max_repeated_items.containment_record_acks or release the record.",
            ));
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
    Ok(changed)
}

/// The sessions of `org_id` recorded on `device_id`, looked up only while the organisation holds
/// an enforcing session record so ordinary check-ins do no extra work.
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
        .session_devices_by_org
        .get(org_id)
        .map(|sessions| {
            sessions
                .iter()
                .filter(|(_, devices)| devices.contains(device_id))
                .map(|(session_id, _)| session_id.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn session_devices(guard: &StoreData, org_id: &str, session_id: &str) -> BTreeSet<String> {
    guard
        .session_devices_by_org
        .get(org_id)
        .and_then(|sessions| sessions.get(session_id))
        .cloned()
        .unwrap_or_default()
}

/// The devices of `org_id` that must confirm `record`.
pub(super) fn expected_devices(
    guard: &StoreData,
    org_id: &str,
    record: &ContainmentRecord,
    local: bool,
) -> Vec<String> {
    let in_org = |device_id: &String| org_owns_device(guard, org_id, device_id, local);
    match record.scope {
        KillScope::Organisation => guard
            .devices
            .iter()
            .map(|d| d.id.clone())
            .filter(in_org)
            .collect(),
        KillScope::Device => {
            let target = record.target_id.clone();
            if in_org(&target) {
                vec![target]
            } else {
                Vec::new()
            }
        }
        KillScope::Session => session_devices(guard, org_id, &record.target_id)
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
        let local = self.outbox_mode() != OutboxMode::Shared;
        let max_wait_s =
            i64::try_from(self.limits.uplink.schedule.kill_delivery_max_s).unwrap_or(i64::MAX);
        let mut guard = self.inner.write().await;
        let mut expired: Vec<(String, ContainmentRecord)> = Vec::new();
        let mut raised: Vec<(String, Finding)> = Vec::new();
        let mut pruned = false;
        let orgs: BTreeSet<String> = guard
            .containments_by_org
            .keys()
            .chain(guard.session_devices_by_org.keys())
            .cloned()
            .collect();
        for org_id in orgs {
            let overdue =
                expire_and_collect_overdue(&mut guard, &org_id, now, max_wait_s, &mut expired);
            for (record, waited_s) in overdue {
                for device_id in expected_devices(&guard, &org_id, &record, local) {
                    let finding_id = delivery_finding_id(&record.id, &device_id);
                    let known = guard.findings.iter().any(|f| f.id == finding_id)
                        || raised.iter().any(|(_, f)| f.id == finding_id);
                    if !known && !record.is_acknowledged_by(&device_id) {
                        raised.push((
                            org_id.clone(),
                            delivery_finding(&guard, &record, &device_id, waited_s, now),
                        ));
                    }
                }
            }
            pruned |= prune_closed_records(&mut guard, &org_id);
            pruned |= guard.prune_session_devices(&org_id);
        }
        if expired.is_empty() && raised.is_empty() && !pruned {
            return Ok(());
        }
        for (org_id, record) in &expired {
            guard.audit.insert(0, expiry_audit(org_id, record, now));
        }
        for (_, finding) in raised.iter().rev() {
            guard.findings.insert(0, finding.clone());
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
        let prev_records = guard.containments_by_org.get(org_id).cloned();
        let confirmed = match apply_acks(guard, org_id, device_id, acks, now) {
            Ok(confirmed) => confirmed,
            Err(err) => {
                restore_org_containments(guard, org_id, prev_records);
                return Err(err);
            }
        };
        if confirmed.is_empty() {
            return Ok(confirmed);
        }
        let prev_audit_len = guard.audit.len();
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
        if let Err(err) = self.persist_store(guard) {
            let added = guard.audit.len().saturating_sub(prev_audit_len);
            guard.audit.drain(..added);
            restore_org_containments(guard, org_id, prev_records);
            return Err(err);
        }
        self.bump_revision(CollectionKind::Containments);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(confirmed)
    }
}

fn restore_org_containments(
    guard: &mut StoreData,
    org_id: &str,
    previous: Option<Vec<ContainmentRecord>>,
) {
    match previous {
        Some(records) => {
            guard.containments_by_org.insert(org_id.to_owned(), records);
        }
        None => {
            guard.containments_by_org.remove(org_id);
        }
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

fn prune_closed_records(guard: &mut StoreData, org_id: &str) -> bool {
    let Some(records) = guard.containments_by_org.get_mut(org_id) else {
        return false;
    };
    let before = records.len();
    let mut closed_kept = 0_usize;
    records.retain(|record| {
        if record.state.is_open() {
            return true;
        }
        if closed_kept < MAX_RETAINED_EVENTS {
            closed_kept = closed_kept.saturating_add(1);
            return true;
        }
        false
    });
    records.len() < before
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
