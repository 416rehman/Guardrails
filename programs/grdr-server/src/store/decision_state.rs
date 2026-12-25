// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, HashSet};

use grdr_comply::HoldLifecycle;
use grdr_core::detect;
use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ApprovalGrade, ApprovalRequest, ApprovalState, DecisionReceipt, Mode,
    PolicyPack, Verdict,
};
use jiff::Timestamp;
use uuid::Uuid;

use super::surfaces_comply_helpers::build_retention_summary;
use super::surfaces_suppressions::finding_is_suppressed;
use super::{MAX_RETAINED_EVENTS, StoreData};

fn drop_priority(receipt: &DecisionReceipt) -> u8 {
    match (receipt.verdict, receipt.mode_applied) {
        (Verdict::Allow, Some(Mode::Watch)) => 0,
        (Verdict::Modify | Verdict::Defer, _) => 1,
        (Verdict::StepUp, _) => 2,
        (Verdict::Deny, _) => 3,
        (Verdict::Allow, _) => 0,
    }
}

pub(crate) fn record_attempt_and_receipt(
    guard: &mut StoreData,
    attempt: ActionAttempt,
    receipt: DecisionReceipt,
    now: Timestamp,
    receipts_per_org_max: usize,
) {
    let org_id = guard
        .org_for_record(&attempt.session_id, &attempt.device_id)
        .to_owned();
    record_receipt_side_effects(guard, &org_id, &attempt.device_name, &receipt, now);

    guard.attempts.push(attempt);
    guard.receipts.push(receipt);
    trim_retained(guard, receipts_per_org_max);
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

    if let Some(finding) = detect::finding_from_receipt(receipt, device_name)
        && !finding_is_suppressed(guard, org_id, &finding, now)
    {
        guard.findings.insert(0, finding);
    }
}

/// Whether the review queue shows a decision: anything that was not a plain allow stays until it
/// is resolved or ages out, however many routine decisions follow it.
fn is_review_item(receipt: &DecisionReceipt) -> bool {
    receipt.verdict != Verdict::Allow || receipt.mode_applied == Some(Mode::Watch)
}

fn owner_opt<'a>(guard: &'a StoreData, receipt: &DecisionReceipt) -> Option<&'a str> {
    guard
        .respond
        .device_orgs
        .get(&receipt.device_id)
        .or_else(|| guard.respond.session_orgs.get(&receipt.session_id))
        .map(String::as_str)
}

fn owner_of<'a>(guard: &'a StoreData, receipt: &DecisionReceipt) -> &'a str {
    owner_opt(guard, receipt).unwrap_or(crate::auth::DEFAULT_TENANT)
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

#[cfg(test)]
pub(crate) fn test_receipts_per_org_max() -> usize {
    grdr_schema::limits::embedded_limits()
        .map_or(usize::MAX, |limits| limits.server.rest.receipts_per_org_max)
}

/// The receipts to evict so that no organisation keeps more than `ceiling`, lowest drop priority
/// and oldest first; one organisation's flood never evicts another's review items.
fn emergency_evictions(
    guard: &StoreData,
    held_ids: &HashSet<String>,
    ceiling: usize,
) -> HashSet<usize> {
    type Candidate = (u8, Timestamp, usize);
    let mut per_org: BTreeMap<&str, (usize, Vec<Candidate>)> = BTreeMap::new();
    for (index, receipt) in guard.receipts.iter().enumerate() {
        let (count, candidates) = per_org.entry(owner_of(guard, receipt)).or_default();
        *count = count.saturating_add(1);
        if !held_ids.contains(&receipt.receipt_id) {
            candidates.push((drop_priority(receipt), receipt.decided_at, index));
        }
    }
    let mut evict = HashSet::new();
    for (count, mut candidates) in per_org.into_values() {
        let overflow = count.saturating_sub(ceiling);
        candidates.sort_unstable();
        evict.extend(candidates.into_iter().take(overflow).map(|(_, _, i)| i));
    }
    evict
}

/// Keeps the newest routine decisions within `MAX_RETAINED_EVENTS`, every review item inside its
/// organisation's decision retention window, every record pinned by an active legal hold, and
/// each organisation within `receipts_per_org_max` whatever the verdicts.
pub(crate) fn trim_retained(guard: &mut StoreData, receipts_per_org_max: usize) {
    let enforce_holds = has_any_active_hold(guard);
    if guard.receipts.len() > MAX_RETAINED_EVENTS {
        let now = Timestamp::now();
        let held_ids: HashSet<String> = if enforce_holds {
            guard
                .receipts
                .iter()
                .filter(|r| {
                    is_record_held(
                        guard,
                        owner_opt(guard, r),
                        &r.session_id,
                        &r.device_id,
                        None,
                    )
                })
                .map(|r| r.receipt_id.clone())
                .collect()
        } else {
            HashSet::new()
        };
        let mut excess = guard.receipts.len().saturating_sub(MAX_RETAINED_EVENTS);
        let mut dropped = Vec::new();
        let mut kept = Vec::with_capacity(guard.receipts.len());
        for receipt in std::mem::take(&mut guard.receipts) {
            if excess > 0 && !is_review_item(&receipt) && !held_ids.contains(&receipt.receipt_id) {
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
                    if held_ids.contains(&receipt.receipt_id) {
                        return false;
                    }
                    let org = owner_of(guard, receipt);
                    let cutoff = *cutoffs
                        .entry(org.to_owned())
                        .or_insert_with(|| decision_cutoff(guard, org, now));
                    cutoff.is_some_and(|cutoff| receipt.decided_at < cutoff)
                });
            guard.receipts = current;
            dropped.extend(aged);
        }
        let evict = emergency_evictions(guard, &held_ids, receipts_per_org_max);
        if !evict.is_empty() {
            let mut kept = Vec::with_capacity(guard.receipts.len().saturating_sub(evict.len()));
            for (i, receipt) in std::mem::take(&mut guard.receipts).into_iter().enumerate() {
                if evict.contains(&i) {
                    dropped.push(receipt);
                } else {
                    kept.push(receipt);
                }
            }
            guard.receipts = kept;
        }
        for receipt in &dropped {
            let owner = guard
                .respond
                .device_orgs
                .get(&receipt.device_id)
                .or_else(|| guard.respond.session_orgs.get(&receipt.session_id))
                .map(String::as_str);
            guard.retained.record(owner, receipt.decided_at, now);
        }
    }
    if guard.attempts.len() > MAX_RETAINED_EVENTS {
        let referenced: HashSet<String> = guard
            .receipts
            .iter()
            .filter(|receipt| is_review_item(receipt))
            .map(|receipt| receipt.attempt_id.clone())
            .collect();
        let held_attempts: HashSet<String> = if enforce_holds {
            guard
                .attempts
                .iter()
                .filter(|attempt| {
                    let owner = guard
                        .respond
                        .device_orgs
                        .get(&attempt.device_id)
                        .or_else(|| guard.respond.session_orgs.get(&attempt.session_id))
                        .map(String::as_str);
                    is_record_held(
                        guard,
                        owner,
                        &attempt.session_id,
                        &attempt.device_id,
                        attempt.user_id.as_deref(),
                    )
                })
                .map(|attempt| attempt.id.clone())
                .collect()
        } else {
            HashSet::new()
        };
        let mut excess = guard.attempts.len().saturating_sub(MAX_RETAINED_EVENTS);
        let kept: Vec<_> = std::mem::take(&mut guard.attempts)
            .into_iter()
            .filter(|attempt| {
                let drop = excess > 0
                    && !referenced.contains(&attempt.id)
                    && !held_attempts.contains(&attempt.id);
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

        trim_retained(&mut data, test_receipts_per_org_max());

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

    #[test]
    fn emergency_ceiling_caps_review_item_flood_and_prefers_keeping_denies() {
        let mut data = StoreData::default();
        let ceiling = test_receipts_per_org_max();
        let total = ceiling + 50;
        for n in 0..total {
            let (verdict, mode) = if n < 100 {
                (Verdict::Allow, Some(Mode::Watch))
            } else {
                (Verdict::Deny, Some(Mode::Block))
            };
            let (attempt, receipt) = pair(n, verdict, mode);
            data.attempts.push(attempt);
            data.receipts.push(receipt);
        }

        trim_retained(&mut data, ceiling);

        assert_eq!(data.receipts.len(), ceiling);
        assert!(
            data.receipts
                .iter()
                .filter(|r| r.verdict == Verdict::Deny)
                .count()
                == total - 100
        );
        assert_eq!(data.retained.unassigned.dropped_receipts, 50);
    }

    #[test]
    fn one_organisations_review_flood_never_evicts_another_organisations_review_items() {
        let mut data = StoreData::default();
        let ceiling = test_receipts_per_org_max();
        data.respond
            .device_orgs
            .insert("dev_flood".into(), "org_flood".into());
        data.respond
            .device_orgs
            .insert("dev_quiet".into(), "org_quiet".into());
        for n in 0..(ceiling + 50) {
            let (attempt, mut receipt) = pair(n, Verdict::Deny, Some(Mode::Block));
            receipt.device_id = "dev_flood".into();
            data.attempts.push(attempt);
            data.receipts.push(receipt);
        }
        for n in 0..3 {
            let (attempt, mut receipt) = pair(ceiling + 100 + n, Verdict::Deny, Some(Mode::Block));
            receipt.device_id = "dev_quiet".into();
            data.attempts.push(attempt);
            data.receipts.push(receipt);
        }

        trim_retained(&mut data, ceiling);

        let kept_for = |device: &str| {
            data.receipts
                .iter()
                .filter(|r| r.device_id == device)
                .count()
        };
        assert_eq!(kept_for("dev_flood"), ceiling);
        assert_eq!(kept_for("dev_quiet"), 3);
    }
}
