// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{HashMap, HashSet};

use grdr_model::{
    ActionAttempt, BatchEventsInput, DecisionReceipt, ProvenanceSource, SignatureStatus,
    TrustedKeyInfo, receipt_target_fingerprint, verify_receipt,
};

use super::StoreData;

type ReceiptsByAttempt<'a> = HashMap<&'a str, Vec<&'a DecisionReceipt>>;

pub(super) fn resolve_stored_provenance(data: &mut StoreData) {
    let keys: HashMap<_, _> = data
        .devices
        .iter()
        .filter_map(|device| Some((device.id.as_str(), device.public_key.as_ref()?)))
        .collect();
    let mut receipts = ReceiptsByAttempt::new();
    for receipt in &data.receipts {
        receipts
            .entry(&receipt.attempt_id)
            .or_default()
            .push(receipt);
    }
    for attempt in &mut data.attempts {
        attempt.provenance = resolve_source(
            attempt,
            &receipts,
            keys.get(attempt.device_id.as_str()).copied(),
        );
    }
}

pub(super) fn resolve_batch_provenance(data: &mut StoreData, batch: &mut BatchEventsInput) {
    let key = data
        .devices
        .iter()
        .find(|device| device.id == batch.device_id)
        .and_then(|device| device.public_key.as_ref());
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
    for attempt in &mut data.attempts {
        existing_ids.insert(attempt.id.clone());
        if let Some(source) = verified_source(attempt, &receipts, key)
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
        attempt.provenance = resolve_source(attempt, &receipts, key);
    }
    data.attempts.extend(batch.attempts.iter().cloned());
    batch.attempts.extend(updated);
}

fn resolve_source(
    attempt: &ActionAttempt,
    receipts: &ReceiptsByAttempt<'_>,
    key: Option<&TrustedKeyInfo>,
) -> ProvenanceSource {
    verified_source(attempt, receipts, key).unwrap_or(match attempt.provenance {
        ProvenanceSource::Claimed => ProvenanceSource::Claimed,
        _ => ProvenanceSource::Unverified,
    })
}

fn verified_source(
    attempt: &ActionAttempt,
    receipts: &ReceiptsByAttempt<'_>,
    key: Option<&TrustedKeyInfo>,
) -> Option<ProvenanceSource> {
    let key = key?;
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
                && verify_receipt(receipt, std::slice::from_ref(key)) == SignatureStatus::Verified
        })
        .then_some(source)
}
