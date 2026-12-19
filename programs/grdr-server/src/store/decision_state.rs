// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, HashSet};

use grdr_core::detect;
use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ApprovalGrade, ApprovalRequest, ApprovalState, DecisionReceipt, Mode,
    PolicyPack, Verdict,
};
use jiff::Timestamp;
use uuid::Uuid;

use super::surfaces_comply_helpers::build_retention_summary;
use super::{MAX_RETAINED_EVENTS, StoreData};

pub(crate) fn record_attempt_and_receipt(
    guard: &mut StoreData,
    attempt: ActionAttempt,
    receipt: DecisionReceipt,
    now: Timestamp,
) {
    let org_id = guard
        .org_for_record(&attempt.session_id, &attempt.device_id)
        .to_owned();
    record_receipt_side_effects(guard, &org_id, &attempt.device_name, &receipt, now);

    guard.attempts.push(attempt);
    guard.receipts.push(receipt);
    trim_retained(guard);
}

pub(crate) fn record_receipt_side_effects(
    guard: &mut StoreData,
    org_id: &str,
    device_name: &str,
    receipt: &DecisionReceipt,
    now: Timestamp,
) {
    bump_rule_counters(guard, org_id, receipt);

    if receipt.verdict == Verdict::StepUp {
        let (rule_title, required_grade) =
            find_rule_metadata(guard.packs_for(org_id), receipt.rule_id.as_deref());
        guard.approvals.insert(
            0,
            ApprovalRequest {
                id: format!("apr_{}", Uuid::now_v7().simple()),
                receipt_id: receipt.receipt_id.clone(),
                session_id: receipt.session_id.clone(),
                device_id: receipt.device_id.clone(),
                device_name: device_name.to_owned(),
                agent_name: receipt.agent_name.clone(),
                action_class: receipt.action_class,
                target: receipt.target.clone(),
                rule_id: receipt
                    .rule_id
                    .clone()
                    .unwrap_or_else(|| "policy.step_up".into()),
                rule_title,
                required_grade,
                reason: receipt.reason.clone(),
                requested_at: now,
                state: ApprovalState::Pending {
                    expires_at: add_seconds(now, 1800),
                },
            },
        );
    }

    if let Some(finding) = detect::finding_from_receipt(receipt, device_name) {
        guard.findings.insert(0, finding);
    }
}

/// Whether the review queue shows a decision: anything that was not a plain allow stays until it
/// is resolved or ages out, however many routine decisions follow it.
fn is_review_item(receipt: &DecisionReceipt) -> bool {
    receipt.verdict != Verdict::Allow || receipt.mode_applied == Some(Mode::Watch)
}

fn owner_of<'a>(guard: &'a StoreData, receipt: &DecisionReceipt) -> &'a str {
    guard
        .respond
        .device_orgs
        .get(&receipt.device_id)
        .or_else(|| guard.respond.session_orgs.get(&receipt.session_id))
        .map_or(crate::auth::DEFAULT_TENANT, String::as_str)
}

/// The instant before which an organisation's decisions have aged out; `None` when it keeps
/// them without limit.
fn decision_cutoff(guard: &StoreData, org: &str, now: Timestamp) -> Option<Timestamp> {
    let retention = &guard.defaults.config.retention;
    let days = match guard.effective_compliance_for(org) {
        Some(comp) => build_retention_summary(&comp, org, retention).decision_days,
        None => retention.decision_days,
    };
    (days > 0).then(|| add_seconds(now, -i64::from(days).saturating_mul(86_400)))
}

/// Keeps the newest routine decisions within `MAX_RETAINED_EVENTS` and every review item that is
/// inside its organisation's decision retention window; the decisions it drops are recorded as
/// a retention horizon so reads disclose the gap.
pub(crate) fn trim_retained(guard: &mut StoreData) {
    if guard.receipts.len() > MAX_RETAINED_EVENTS {
        let now = Timestamp::now();
        let mut excess = guard.receipts.len().saturating_sub(MAX_RETAINED_EVENTS);
        let mut dropped = Vec::new();
        let mut kept = Vec::with_capacity(guard.receipts.len());
        for receipt in std::mem::take(&mut guard.receipts) {
            if excess > 0 && !is_review_item(&receipt) {
                excess = excess.saturating_sub(1);
                dropped.push(receipt);
            } else {
                kept.push(receipt);
            }
        }
        guard.receipts = kept;
        if excess > 0 {
            let mut cutoffs: BTreeMap<String, Option<Timestamp>> = BTreeMap::new();
            let (aged, current): (Vec<_>, Vec<_>) = std::mem::take(&mut guard.receipts)
                .into_iter()
                .partition(|receipt| {
                    let org = owner_of(guard, receipt);
                    let cutoff = *cutoffs
                        .entry(org.to_owned())
                        .or_insert_with(|| decision_cutoff(guard, org, now));
                    cutoff.is_some_and(|cutoff| receipt.decided_at < cutoff)
                });
            guard.receipts = current;
            dropped.extend(aged);
        }
        for receipt in &dropped {
            let owner = guard
                .respond
                .device_orgs
                .get(&receipt.device_id)
                .or_else(|| guard.respond.session_orgs.get(&receipt.session_id));
            guard
                .retained
                .record(owner.map(String::as_str), receipt.decided_at, now);
        }
    }
    if guard.attempts.len() > MAX_RETAINED_EVENTS {
        let referenced: HashSet<&str> = guard
            .receipts
            .iter()
            .filter(|receipt| is_review_item(receipt))
            .map(|receipt| receipt.attempt_id.as_str())
            .collect();
        let mut excess = guard.attempts.len().saturating_sub(MAX_RETAINED_EVENTS);
        let kept: Vec<_> = std::mem::take(&mut guard.attempts)
            .into_iter()
            .filter(|attempt| {
                let drop = excess > 0 && !referenced.contains(attempt.id.as_str());
                excess = excess.saturating_sub(usize::from(drop));
                !drop
            })
            .collect();
        guard.attempts = kept;
    }
}

pub(crate) fn bump_rule_counters(guard: &mut StoreData, org_id: &str, receipt: &DecisionReceipt) {
    let Some(rule_id) = &receipt.rule_id else {
        return;
    };
    let rule_exists = guard
        .packs_for(org_id)
        .iter()
        .any(|pack| pack.rules.iter().any(|rule| &rule.id == rule_id));
    if !rule_exists {
        return;
    }
    let counters = guard
        .rule_hits_by_org
        .entry(org_id.to_owned())
        .or_default()
        .entry(rule_id.clone())
        .or_default();
    counters.hits = counters.hits.saturating_add(1);
    if receipt.verdict == Verdict::StepUp {
        counters.would_ask_hits = counters.would_ask_hits.saturating_add(1);
    } else if receipt.verdict == Verdict::Deny {
        counters.would_block_hits = counters.would_block_hits.saturating_add(1);
    }
}

pub(crate) fn find_rule_metadata(
    packs: &[PolicyPack],
    rule_id: Option<&str>,
) -> (String, ApprovalGrade) {
    let Some(target) = rule_id else {
        return ("Policy approval required".into(), ApprovalGrade::G1);
    };
    packs
        .iter()
        .flat_map(|p| p.rules.iter())
        .find(|r| r.id == target)
        .map(|r| (r.title.clone(), r.min_grade))
        .unwrap_or_else(|| (target.into(), ApprovalGrade::G1))
}

pub(crate) fn expire_pending_approvals(approvals: &mut [ApprovalRequest], now: Timestamp) -> bool {
    let mut changed = false;
    for approval in approvals {
        if let ApprovalState::Pending { expires_at } = approval.state
            && expires_at <= now
        {
            approval.state = ApprovalState::Expired { expired_at: now };
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use grdr_model::{ActionAttempt, ActionClass, ControlPoint};

    use super::*;

    fn pair(n: usize, verdict: Verdict, mode: Option<Mode>) -> (ActionAttempt, DecisionReceipt) {
        let attempt: ActionAttempt = serde_json::from_value(serde_json::json!({
            "id": format!("att_{n}"),
            "session_id": "sess_1",
            "device_id": "dev_1",
            "device_name": "laptop",
            "agent_name": "claude-code",
            "action_class": "file.read",
            "control_point": "hook",
            "target": format!("/tmp/{n}"),
            "summary": "Read a file",
            "timestamp": "2026-12-01T10:00:00Z",
        }))
        .expect("attempt");
        let receipt = DecisionReceipt {
            receipt_id: format!("rcp_{n}"),
            attempt_id: attempt.id.clone(),
            session_id: "sess_1".into(),
            device_id: "dev_1".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: format!("/tmp/{n}"),
            verdict,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: mode,
            grant_id: None,
            reason: "Test".into(),
            next_step: String::new(),
            receipt_digest: String::new(),
            decided_at: Timestamp::now(),
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };
        (attempt, receipt)
    }

    #[test]
    fn routine_decisions_never_push_a_blocked_or_watched_one_out_of_the_review_queue() {
        let mut data = StoreData::default();
        let mut push = |n: usize, verdict, mode| {
            let (attempt, receipt) = pair(n, verdict, mode);
            data.attempts.push(attempt);
            data.receipts.push(receipt);
        };
        push(0, Verdict::Deny, Some(Mode::Block));
        push(1, Verdict::Allow, Some(Mode::Watch));
        for n in 2..(MAX_RETAINED_EVENTS + 40) {
            push(n, Verdict::Allow, None);
        }

        trim_retained(&mut data);

        let kept: Vec<&str> = data
            .receipts
            .iter()
            .map(|r| r.receipt_id.as_str())
            .collect();
        assert!(kept.contains(&"rcp_0"), "the blocked decision stays");
        assert!(kept.contains(&"rcp_1"), "the watched decision stays");
        assert_eq!(data.receipts.len(), MAX_RETAINED_EVENTS);
        assert!(
            !kept.contains(&"rcp_2"),
            "the oldest routine decision leaves first"
        );
        let attempts: Vec<&str> = data.attempts.iter().map(|a| a.id.as_str()).collect();
        assert!(attempts.contains(&"att_0") && attempts.contains(&"att_1"));
        assert_eq!(data.attempts.len(), MAX_RETAINED_EVENTS);
    }
}
