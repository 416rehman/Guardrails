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

fn verified_source(
    attempt: &ActionAttempt,
    receipts: &ReceiptsByAttempt<'_>,
    device_signed: impl Fn(&DecisionReceipt) -> bool,
) -> Option<ProvenanceSource> {
    let source = ProvenanceSource::from_verified_source(attempt.control_point);
    if source == ProvenanceSource::Unverified {
        return None;
    }
    receipts
        .get(attempt.id.as_str())?
        .iter()
        .any(|receipt| {
            receipt.device_id == attempt.device_id
                && receipt.session_id == attempt.session_id
                && receipt.control_point == attempt.control_point
                && receipt.action_class == attempt.action_class
                && receipt.agent_name == attempt.agent_name
                && (receipt.target == attempt.target
                    || receipt.target == receipt_target_fingerprint(&attempt.target))
                && device_signed(receipt)
        })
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
