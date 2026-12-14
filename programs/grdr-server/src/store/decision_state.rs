// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_core::detect;
use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ApprovalGrade, ApprovalRequest, ApprovalState, DecisionReceipt, PolicyPack,
    Verdict,
};
use jiff::Timestamp;
use uuid::Uuid;

use super::device_audit::keep_within_budgets;
use super::{MAX_RETAINED_EVENTS, StoreData};

pub(crate) fn record_attempt_and_receipt(
    guard: &mut StoreData,
    attempt: ActionAttempt,
    receipt: DecisionReceipt,
    now: Timestamp,
    default_org: &str,
    principal: &str,
) {
    let org_id = guard
        .org_for_record(&attempt.session_id, &attempt.device_id, default_org)
        .to_owned();
    record_receipt_side_effects(
        guard,
        &org_id,
        &attempt.device_name,
        &receipt,
        now,
        principal,
    );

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
    principal: &str,
) {
    bump_rule_counters(guard, org_id, receipt);

    if receipt.verdict == Verdict::StepUp {
        let (rule_title, required_grade) =
            find_rule_metadata(guard.packs_for(org_id), receipt.rule_id.as_deref());
        guard.approvals.insert(
            0,
            ApprovalRequest {
                organisation: None,
                requested_by: Some(principal.into()),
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

pub(crate) fn trim_retained(guard: &mut StoreData) {
    if guard.attempts.len() > MAX_RETAINED_EVENTS {
        let drop_count = guard.attempts.len().saturating_sub(MAX_RETAINED_EVENTS);
        guard.attempts.drain(..drop_count);
    }
    if guard.receipts.len() > MAX_RETAINED_EVENTS {
        let drop_count = guard.receipts.len().saturating_sub(MAX_RETAINED_EVENTS);
        let now = Timestamp::now();
        let orgs = &guard.respond;
        for dropped in guard.receipts.drain(..drop_count) {
            let owner = orgs
                .device_orgs
                .get(&dropped.device_id)
                .or_else(|| orgs.session_orgs.get(&dropped.session_id));
            guard
                .retained
                .record(owner.map(String::as_str), dropped.decided_at, now);
        }
    }
    keep_within_budgets(&mut guard.audit);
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
