// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Operator Plane's hash-chained audit log, newest entry first.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use grdr_crypto::domain_sha256_hex;

const OPERATOR_AUDIT_DOMAIN: &str = "grdr.operator.audit.v1";
const GENESIS_AUDIT_HASH: &str = "genesis";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorAuditEntry {
    pub seq: u64,
    pub id: String,
    pub timestamp: Timestamp,
    pub realm: String,
    pub kind: String,
    pub actor: String,
    pub target: String,
    pub summary: String,
    pub prev_hash: String,
    pub hash: String,
}

pub(crate) fn append_operator_audit(
    audit: &mut Vec<OperatorAuditEntry>,
    kind: &str,
    actor: &str,
    target: &str,
    summary: String,
    timestamp: Timestamp,
) {
    let seq = audit.first().map_or(1, |head| head.seq.saturating_add(1));
    let prev_hash = audit
        .first()
        .map_or_else(|| GENESIS_AUDIT_HASH.to_owned(), |head| head.hash.clone());
    let id = format!("opa_{}", Uuid::now_v7().simple());
    let realm = "operator".to_owned();
    let hash = compute_operator_audit_hash(
        seq,
        &id,
        &timestamp.to_string(),
        &realm,
        kind,
        actor,
        target,
        &summary,
        &prev_hash,
    );
    audit.insert(
        0,
        OperatorAuditEntry {
            seq,
            id,
            timestamp,
            realm,
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            target: target.to_owned(),
            summary,
            prev_hash,
            hash,
        },
    );
}

pub(crate) fn verify_operator_audit_chain(audit: &[OperatorAuditEntry]) -> bool {
    let mut expected_prev = GENESIS_AUDIT_HASH;
    for (idx, entry) in audit.iter().rev().enumerate() {
        let expected_seq = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
        if entry.seq != expected_seq
            || entry.realm != "operator"
            || entry.prev_hash != expected_prev
        {
            return false;
        }
        let expected_hash = compute_operator_audit_hash(
            entry.seq,
            &entry.id,
            &entry.timestamp.to_string(),
            &entry.realm,
            &entry.kind,
            &entry.actor,
            &entry.target,
            &entry.summary,
            &entry.prev_hash,
        );
        if entry.hash != expected_hash {
            return false;
        }
        expected_prev = &entry.hash;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn compute_operator_audit_hash(
    seq: u64,
    id: &str,
    timestamp: &str,
    realm: &str,
    kind: &str,
    actor: &str,
    target: &str,
    summary: &str,
    prev_hash: &str,
) -> String {
    let payload =
        format!("{seq}|{id}|{timestamp}|{realm}|{kind}|{actor}|{target}|{summary}|{prev_hash}");
    domain_sha256_hex(OPERATOR_AUDIT_DOMAIN, payload.as_bytes())
}
