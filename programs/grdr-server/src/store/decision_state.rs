// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_comply::HoldLifecycle;
use grdr_core::detect;
use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ApprovalGrade, ApprovalRequest, ApprovalState, DecisionReceipt, PolicyPack,
    Verdict,
};
use jiff::Timestamp;
use uuid::Uuid;

use super::device_audit::keep_within_budgets;
use super::surfaces_suppressions::finding_is_suppressed;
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

    if let Some(finding) = detect::finding_from_receipt(receipt, device_name)
        && !finding_is_suppressed(guard, org_id, &finding, now)
    {
        guard.findings.insert(0, finding);
    }
}

fn has_any_active_hold(guard: &StoreData) -> bool {
    guard.surfaces.compliance_by_org.values().any(|c| {
        c.legal_holds
            .iter()
            .any(|h| h.lifecycle != HoldLifecycle::Released)
    })
}

fn is_record_held(
    guard: &StoreData,
    org_id: Option<&str>,
    session_id: &str,
    device_id: &str,
    user_id: Option<&str>,
) -> bool {
    let resolved_user = user_id.or_else(|| {
        guard
            .devices
            .iter()
            .find(|d| d.id == device_id)
            .and_then(|d| d.user_id.as_deref())
    });
    let resolved_pseudonym = resolved_user.and_then(|uid| {
        guard
            .user_directory
            .iter()
            .find(|u| u.id == uid || u.email == uid || u.pseudonym_id == uid)
            .map(|u| u.pseudonym_id.as_str())
    });
    let matches_hold = |h: &grdr_comply::Hold| {
        h.lifecycle != HoldLifecycle::Released
            && (h.scope.session_ids.iter().any(|s| s == session_id)
                || resolved_user.is_some_and(|uid| h.scope.pseudonyms.iter().any(|p| p == uid))
                || resolved_pseudonym
                    .filter(|ps| !ps.is_empty())
                    .is_some_and(|ps| h.scope.pseudonyms.iter().any(|p| p == ps)))
    };
    match org_id {
        Some(org) => guard.compliance_for(org).is_some_and(|c| {
            c.legal_holds
                .iter()
                .any(|h| h.organisation == org && matches_hold(h))
        }),
        None => guard
            .surfaces
            .compliance_by_org
            .values()
            .any(|c| c.legal_holds.iter().any(matches_hold)),
    }
}

pub(crate) fn trim_retained(guard: &mut StoreData) {
    let enforce_holds = has_any_active_hold(guard);
    if guard.attempts.len() > MAX_RETAINED_EVENTS {
        let drop_count = guard.attempts.len().saturating_sub(MAX_RETAINED_EVENTS);
        if enforce_holds {
            let mut remaining = drop_count;
            let mut keep = Vec::with_capacity(guard.attempts.len());
            let drained = std::mem::take(&mut guard.attempts);
            for attempt in drained {
                let owner = guard
                    .respond
                    .device_orgs
                    .get(&attempt.device_id)
                    .or_else(|| guard.respond.session_orgs.get(&attempt.session_id))
                    .map(String::as_str);
                if remaining > 0
                    && !is_record_held(
                        guard,
                        owner,
                        &attempt.session_id,
                        &attempt.device_id,
                        attempt.user_id.as_deref(),
                    )
                {
                    remaining = remaining.saturating_sub(1);
                } else {
                    keep.push(attempt);
                }
            }
            guard.attempts = keep;
        } else {
            guard.attempts.drain(..drop_count);
        }
    }
    if guard.receipts.len() > MAX_RETAINED_EVENTS {
        let drop_count = guard.receipts.len().saturating_sub(MAX_RETAINED_EVENTS);
        let now = Timestamp::now();
        if enforce_holds {
            let mut remaining = drop_count;
            let mut keep = Vec::with_capacity(guard.receipts.len());
            let drained = std::mem::take(&mut guard.receipts);
            for receipt in drained {
                let owner = guard
                    .respond
                    .device_orgs
                    .get(&receipt.device_id)
                    .or_else(|| guard.respond.session_orgs.get(&receipt.session_id))
                    .map(String::as_str);
                if remaining > 0
                    && !is_record_held(guard, owner, &receipt.session_id, &receipt.device_id, None)
                {
                    remaining = remaining.saturating_sub(1);
                    guard.retained.record(owner, receipt.decided_at, now);
                } else {
                    keep.push(receipt);
                }
            }
            guard.receipts = keep;
        } else {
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
        return ("Policy approval required".into(), ApprovalGrade::G3);
    };
    packs
        .iter()
        .flat_map(|p| p.rules.iter())
        .find(|r| r.id == target)
        .map(|r| (r.title.clone(), r.min_grade))
        .unwrap_or_else(|| (target.into(), ApprovalGrade::G3))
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
