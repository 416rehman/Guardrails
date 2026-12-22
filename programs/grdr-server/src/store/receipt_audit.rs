// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_core::audit::{GENESIS_PREV_HASH, compute_chain_hash, merkle_root_hex};
use grdr_crypto::{SigningKeypair, open_token, seal_token};
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{ActionAttempt, BatchEventsInput, CodedError, DecisionReceipt};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::persistence::EmbeddedStorage;

const DECISION_AUDIT: &str = "decision_audit";
const HEAD: &str = "head";
const HEAD_DOMAIN: &str = "grdr.store.decision_audit_head.v1";

#[derive(Deserialize, Serialize)]
struct AuditHead {
    seq: u64,
    entry_hash: String,
}

impl EmbeddedStorage {
    pub(super) fn record_decision_audit(
        &self,
        signing_key: &SigningKeypair,
        attempt: &ActionAttempt,
        receipt: &DecisionReceipt,
    ) -> Result<(), CodedError> {
        self.check_ingest_capacity()?;
        let bytes = serde_json::to_vec(receipt).map_err(|_| write_error())?;
        let root = merkle_root_hex(&[&bytes]);
        let key = signing_key.derive_aead_key(HEAD_DOMAIN);
        let mut prior = self.kv_get(DECISION_AUDIT, HEAD)?;
        loop {
            let (seq, prev_hash) = match prior.as_deref() {
                Some(raw) => {
                    let token: String = serde_json::from_str(raw).map_err(|_| invalid_head())?;
                    let payload =
                        open_token(&key, HEAD_DOMAIN, &[], &token).map_err(|_| invalid_head())?;
                    let head: AuditHead =
                        serde_json::from_slice(&payload).map_err(|_| invalid_head())?;
                    (
                        head.seq.checked_add(1).ok_or_else(invalid_head)?,
                        head.entry_hash,
                    )
                }
                None => (1, GENESIS_PREV_HASH.to_owned()),
            };
            let mut entry = BTreeMap::from([
                ("prev_hash", Value::from(prev_hash.as_str())),
                ("receipt_id", Value::from(receipt.receipt_id.as_str())),
                ("receipt_root", Value::from(root.as_str())),
                ("seq", Value::from(seq)),
            ]);
            let payload = serde_json::to_vec(&entry).map_err(|_| write_error())?;
            let entry_hash = compute_chain_hash(&prev_hash, &payload);
            entry.insert("entry_hash", Value::from(entry_hash.as_str()));
            let record = serde_json::to_string(&entry).map_err(|_| write_error())?;
            self.check_ingest_capacity()?;
            self.relational
                .put_kv(&self.org_ctx, DECISION_AUDIT, &entry_hash, &record)?;
            let head =
                serde_json::to_vec(&AuditHead { seq, entry_hash }).map_err(|_| write_error())?;
            let sealed = seal_token(&key, HEAD_DOMAIN, &[], &head).map_err(|_| write_error())?;
            let encoded = serde_json::to_string(&sealed).map_err(|_| write_error())?;
            self.check_ingest_capacity()?;
            if self.kv_put_if_unchanged(DECISION_AUDIT, HEAD, prior.as_deref(), &encoded)? {
                return self.append_batch(
                    &BatchEventsInput {
                        device_id: receipt.device_id.clone(),
                        attempts: vec![attempt.clone()],
                        receipts: vec![receipt.clone()],
                    },
                    Timestamp::now().as_millisecond(),
                );
            }
            prior = self.kv_get(DECISION_AUDIT, HEAD)?;
        }
    }
}

fn write_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Could not record the decision audit entry.",
        "Check server state storage and retry.",
    )
}

fn invalid_head() -> CodedError {
    CodedError::new(
        CODE_STORE_CORRUPT,
        "Could not verify the decision audit head.",
        "Check the decision audit state and server signing key.",
    )
}
