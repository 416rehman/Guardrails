// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks the signed receipts of a pushed batch against the device's keys and the grants they
//! consume, without changing the store.

use std::collections::HashMap;

use grdr_model::error::CODE_STORE_IO;
use grdr_model::{
    ActionAttempt, BatchEventsInput, CodedError, DecisionReceipt, Grant, SignatureStatus,
    SigningKeypairExt as _, TrustedKeyInfo, receipt_target_fingerprint, verify_grant,
    verify_receipt,
};
use jiff::Timestamp;

use super::device_credentials::{forbidden, invalid_proof};
use super::device_inventory::grant_applies_to;
use super::receipt_dedup::StagedReceiptDedup;
use super::session_ops::receipt_matches_grant;
use super::{AppState, StoreData};

/// Receipts the server has not stored yet, the grants they use up, and the device keys to pin.
pub(super) struct StagedReceipts {
    pub(super) receipts: Vec<DecisionReceipt>,
    pub(super) grants: HashMap<usize, Grant>,
    pub(super) keys_to_pin: HashMap<String, TrustedKeyInfo>,
}

/// What a grant check needs to know about the store and the batch around it.
struct GrantCheck<'a> {
    staged: &'a StoreData,
    validated_attempts: &'a [ActionAttempt],
    grant_keys: &'a [TrustedKeyInfo],
    max_skew_secs: u64,
    now: Timestamp,
}

impl AppState {
    pub(super) fn stage_receipts(
        &self,
        staged: &StoreData,
        batch: &BatchEventsInput,
        validated_attempts: &[ActionAttempt],
        device_keys: &[TrustedKeyInfo],
        dedup: &mut StagedReceiptDedup,
        now: Timestamp,
    ) -> Result<StagedReceipts, CodedError> {
        let device_id = batch.device_id.as_str();
        let grant_keys = self.trusted_keys();
        let check = GrantCheck {
            staged,
            validated_attempts,
            grant_keys: &grant_keys,
            max_skew_secs: self.limits.server.ingest.max_skew_seconds,
            now,
        };
        let mut out = StagedReceipts {
            receipts: Vec::new(),
            grants: HashMap::new(),
            keys_to_pin: HashMap::new(),
        };
        let mut known: HashMap<_, _> = staged
            .receipts
            .iter()
            .map(|receipt| (receipt.receipt_id.as_str(), receipt))
            .collect();
        for receipt in &batch.receipts {
            let Some(matched_key) = device_keys.iter().find(|candidate| {
                verify_receipt(receipt, std::slice::from_ref(*candidate))
                    == SignatureStatus::Verified
            }) else {
                return Err(invalid_proof());
            };
            if let Some(previous) = known.insert(&receipt.receipt_id, receipt) {
                if previous.signature == receipt.signature && previous.device_id == device_id {
                    let _ = dedup.check_and_stage(receipt, &self.limits, now)?;
                    continue;
                }
                return Err(forbidden(
                    "Receipt ID is already assigned to different evidence.",
                ));
            }
            if dedup.check_and_stage(receipt, &self.limits, now)? {
                continue;
            }
            out.keys_to_pin
                .entry(matched_key.key_id.clone())
                .or_insert_with(|| matched_key.clone());
            if let Some(grant_id) = &receipt.grant_id {
                self.consume_grant(&check, &mut out.grants, grant_id, receipt)?;
            }
            let mut receipt = receipt.clone();
            receipt.signature_verified = Some(true);
            out.receipts.push(receipt);
        }
        Ok(out)
    }

    fn consume_grant(
        &self,
        check: &GrantCheck<'_>,
        updated_grants: &mut HashMap<usize, Grant>,
        grant_id: &str,
        receipt: &DecisionReceipt,
    ) -> Result<(), CodedError> {
        let device_id = receipt.device_id.as_str();
        let unavailable = || forbidden("Receipt grant is unavailable to the authenticated device.");
        let (position, original) = check
            .staged
            .grants
            .iter()
            .enumerate()
            .find(|(_, grant)| grant.grant_id == grant_id && grant_applies_to(grant, device_id))
            .filter(|(_, grant)| verify_grant(grant, check.grant_keys) == SignatureStatus::Verified)
            .ok_or_else(unavailable)?;
        let active_grant = updated_grants.get(&position).unwrap_or(original);
        let linked_attempt = check
            .validated_attempts
            .iter()
            .chain(&check.staged.attempts)
            .find(|attempt| {
                attempt.id == receipt.attempt_id
                    && attempt.device_id == device_id
                    && attempt.session_id == receipt.session_id
                    && attempt.action_class == receipt.action_class
                    && (receipt.target == attempt.target
                        || receipt.target == receipt_target_fingerprint(&attempt.target))
            });
        if !receipt_matches_grant(
            active_grant,
            receipt,
            linked_attempt,
            check.max_skew_secs,
            check.now,
        ) {
            return Err(unavailable());
        }
        let grant = updated_grants
            .entry(position)
            .or_insert_with(|| original.clone());
        let remaining = grant.remaining_uses;
        grant.consume_use();
        if grant.remaining_uses != remaining {
            self.signing_key.sign_grant(grant).map_err(|_| {
                CodedError::new(
                    CODE_STORE_IO,
                    "Could not sign the updated grant.",
                    "Retry ingest.",
                )
            })?;
        }
        Ok(())
    }
}
