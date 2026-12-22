// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{HashMap, HashSet};

use grdr_model::{
    ActionAttempt, BatchEventsInput, DecisionReceipt, Grant, GrantScope, ProvenanceSource,
    SignatureStatus, TrustedKeyInfo, receipt_target_fingerprint, verify_receipt,
};
use jiff::Timestamp;

use super::StoreData;
use super::device_inventory::grant_applies_to;

type ReceiptsByAttempt<'a> = HashMap<&'a str, Vec<&'a DecisionReceipt>>;

pub(super) fn resolve_stored_provenance(
    data: &mut StoreData,
    device_receipts: &HashMap<String, HashSet<String>>,
) {
    let mut receipts = ReceiptsByAttempt::new();
    for receipt in data.receipts.iter().filter(|receipt| {
        device_receipts
            .get(&receipt.device_id)
            .is_some_and(|ids| ids.contains(&receipt.receipt_id))
    }) {
        receipts
            .entry(&receipt.attempt_id)
            .or_default()
            .push(receipt);
    }
    for attempt in &mut data.attempts {
        attempt.provenance = resolve_source(attempt, &receipts, |_| true);
    }
}

pub(super) fn resolve_batch_provenance(
    data: &mut StoreData,
    batch: &mut BatchEventsInput,
    keys: &[TrustedKeyInfo],
) {
    let mut receipts = ReceiptsByAttempt::new();
    for receipt in &batch.receipts {
        if receipt.device_id == batch.device_id {
            receipts
                .entry(&receipt.attempt_id)
                .or_default()
                .push(receipt);
        }
    }

    let mut existing_ids = HashSet::new();
    let mut updated = Vec::new();
    for attempt in data
        .attempts
        .iter_mut()
        .filter(|attempt| attempt.device_id == batch.device_id)
    {
        existing_ids.insert(attempt.id.clone());
        if let Some(source) =
            verified_source(attempt, &receipts, |receipt| is_signed_by(receipt, keys))
            && source != attempt.provenance
        {
            attempt.provenance = source;
            updated.push(attempt.clone());
        }
    }
    batch
        .attempts
        .retain(|attempt| existing_ids.insert(attempt.id.clone()));

    let new_ids: HashSet<_> = batch
        .attempts
        .iter()
        .map(|attempt| attempt.id.as_str())
        .collect();
    for receipt in &data.receipts {
        if receipt.device_id == batch.device_id && new_ids.contains(receipt.attempt_id.as_str()) {
            receipts
                .entry(&receipt.attempt_id)
                .or_default()
                .push(receipt);
        }
    }
    for attempt in &mut batch.attempts {
        attempt.provenance =
            resolve_source(attempt, &receipts, |receipt| is_signed_by(receipt, keys));
    }
    data.attempts.extend(batch.attempts.iter().cloned());
    batch.attempts.extend(updated);
}

fn resolve_source(
    attempt: &ActionAttempt,
    receipts: &ReceiptsByAttempt<'_>,
    device_signed: impl Fn(&DecisionReceipt) -> bool,
) -> ProvenanceSource {
    verified_source(attempt, receipts, device_signed).unwrap_or(match attempt.provenance {
        ProvenanceSource::Claimed => ProvenanceSource::Claimed,
        _ => ProvenanceSource::Unverified,
    })
}

pub(crate) fn receipt_matches_attempt(attempt: &ActionAttempt, receipt: &DecisionReceipt) -> bool {
    receipt.attempt_id == attempt.id
        && receipt.device_id == attempt.device_id
        && receipt.session_id == attempt.session_id
        && receipt.control_point == attempt.control_point
        && receipt.action_class == attempt.action_class
        && receipt.agent_name == attempt.agent_name
        && (receipt.target == attempt.target
            || receipt.target == receipt_target_fingerprint(&attempt.target))
}

fn verified_source(
    attempt: &ActionAttempt,
    receipts: &ReceiptsByAttempt<'_>,
    device_signed: impl Fn(&DecisionReceipt) -> bool,
) -> Option<ProvenanceSource> {
    let source = ProvenanceSource::from_verified_source(attempt.control_point);
    if source == ProvenanceSource::Unverified
        || (attempt.provenance == ProvenanceSource::Claimed && source == ProvenanceSource::Mediated)
    {
        return None;
    }
    receipts
        .get(attempt.id.as_str())?
        .iter()
        .any(|receipt| receipt_matches_attempt(attempt, receipt) && device_signed(receipt))
        .then_some(source)
}

fn is_signed_by(receipt: &DecisionReceipt, keys: &[TrustedKeyInfo]) -> bool {
    verify_receipt(receipt, keys) == SignatureStatus::Verified
}

pub(super) fn receipt_matches_grant(
    grant: &Grant,
    receipt: &DecisionReceipt,
    linked_attempt: Option<&ActionAttempt>,
    max_skew_secs: u64,
    now: Timestamp,
) -> bool {
    if !grant_applies_to(grant, &receipt.device_id)
        || now.as_second().abs_diff(receipt.decided_at.as_second()) > max_skew_secs
        || grant.action_class != receipt.action_class
        || (matches!(grant.scope, GrantScope::Once | GrantScope::Session)
            && grant.session_id != receipt.session_id)
    {
        return false;
    }
    if let Some(attempt) = linked_attempt {
        return grant.matches(attempt, receipt.decided_at);
    }
    if grant.target_pattern.starts_with("sha256:") && receipt.target.starts_with("sha256:") {
        return grant.is_active(receipt.decided_at) && grant.target_pattern == receipt.target;
    }
    let probe = ActionAttempt {
        id: receipt.attempt_id.clone(),
        session_id: receipt.session_id.clone(),
        device_id: receipt.device_id.clone(),
        device_name: String::new(),
        agent_name: receipt.agent_name.clone(),
        action_class: receipt.action_class,
        control_point: receipt.control_point,
        target: receipt.target.clone(),
        summary: String::new(),
        timestamp: receipt.decided_at,
        ..Default::default()
    };
    grant.matches(&probe, receipt.decided_at)
}

#[cfg(test)]
mod tests {
    use grdr_model::{ActionClass, ControlPoint, Verdict};
    use jiff::Timestamp;

    use super::*;

    fn receipt_for(attempt: &ActionAttempt) -> DecisionReceipt {
        DecisionReceipt {
            receipt_id: "rcpt-1".to_owned(),
            attempt_id: attempt.id.clone(),
            session_id: attempt.session_id.clone(),
            device_id: attempt.device_id.clone(),
            agent_name: attempt.agent_name.clone(),
            action_class: attempt.action_class,
            control_point: attempt.control_point,
            target: attempt.target.clone(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "ok".to_owned(),
            next_step: String::new(),
            receipt_digest: "digest".to_owned(),
            decided_at: Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        }
    }

    #[test]
    fn claimed_proxy_attempt_is_never_promoted_to_mediated() {
        let claimed = ActionAttempt {
            id: "att-claimed".to_owned(),
            session_id: "sess-1".to_owned(),
            device_id: "dev-1".to_owned(),
            agent_name: "claude-code".to_owned(),
            action_class: ActionClass::DataFlow,
            control_point: ControlPoint::Proxy,
            target: "otlp://traces/json".to_owned(),
            provenance: ProvenanceSource::Claimed,
            ..ActionAttempt::default()
        };
        let matching_receipt = receipt_for(&claimed);
        let receipts = ReceiptsByAttempt::from([("att-claimed", vec![&matching_receipt])]);
        assert_eq!(
            resolve_source(&claimed, &receipts, |_| true),
            ProvenanceSource::Claimed
        );

        let unverified = ActionAttempt {
            id: "att-unverified".to_owned(),
            provenance: ProvenanceSource::Unverified,
            ..claimed
        };
        let matching_unverified = receipt_for(&unverified);
        let receipts_unverified =
            ReceiptsByAttempt::from([("att-unverified", vec![&matching_unverified])]);
        assert_eq!(
            resolve_source(&unverified, &receipts_unverified, |_| true),
            ProvenanceSource::Mediated
        );
    }
}
