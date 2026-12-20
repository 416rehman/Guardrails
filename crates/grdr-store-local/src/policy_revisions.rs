// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Persisted local policy revisions and shared IPC status/rules snapshots for `grdr-daemon` and `grdr`.

use std::collections::BTreeMap;

use grdr_crypto::domain_sha256_hex;
use grdr_model::{Mode, PolicyPack, PolicyRule};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::StoreError;

const EFFECTIVE_PACKS_HASH_DOMAIN: &str = "grdr.policy.effective-packs.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyRevisionOrigin {
    Baseline,
    SetMode {
        rule_id: String,
        previous_mode: Mode,
        new_mode: Mode,
    },
    ApplyDraft {
        pack_ids: Vec<String>,
        reason: String,
    },
    Rollback {
        from_revision: u64,
        to_revision: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalPolicyRevision {
    pub revision: u64,
    pub layer: String,
    pub effective_hash: String,
    pub summary: String,
    pub origin: PolicyRevisionOrigin,
    pub created_at: Timestamp,
    pub packs: Vec<PolicyPack>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalPolicyRevisionSummary {
    pub revision: u64,
    pub layer: String,
    pub effective_hash: String,
    pub summary: String,
    pub origin: PolicyRevisionOrigin,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalPolicyStatusSnapshot {
    pub layer: String,
    pub current_revision: u64,
    pub baseline_revision: u64,
    pub new_revisions: u64,
    pub effective_hash: String,
    pub pack_count: usize,
    pub rule_count: usize,
    pub revisions: Vec<LocalPolicyRevisionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalPolicyRulesSnapshot {
    pub layer: String,
    pub revision: u64,
    pub effective_hash: String,
    pub packs: Vec<PolicyPack>,
    pub locked_rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalPolicyMutationResult {
    pub layer: String,
    pub revision: u64,
    pub previous_revision: u64,
    pub effective_hash: String,
    pub summary: String,
    pub origin: PolicyRevisionOrigin,
}

impl LocalPolicyRevision {
    #[must_use]
    pub fn to_summary(&self) -> LocalPolicyRevisionSummary {
        LocalPolicyRevisionSummary {
            revision: self.revision,
            layer: self.layer.clone(),
            effective_hash: self.effective_hash.clone(),
            summary: self.summary.clone(),
            origin: self.origin.clone(),
            created_at: self.created_at,
        }
    }
}

#[must_use]
pub fn compute_local_packs_hash(packs: &[PolicyPack]) -> String {
    let mut ordered: BTreeMap<&str, BTreeMap<&str, &PolicyRule>> = BTreeMap::new();
    for pack in packs {
        let entry = ordered.entry(pack.id.as_str()).or_default();
        for rule in &pack.rules {
            entry.insert(rule.id.as_str(), rule);
        }
    }
    let mut material = String::new();
    for (pack_id, rules) in ordered {
        material.push_str(pack_id);
        material.push('\n');
        for (rule_id, rule) in rules {
            let cedar = rule.cedar.as_deref().unwrap_or("");
            material.push_str(&format!(
                "{rule_id:?}|{:?}|{:?}|{}|{}|{:?}|{cedar:?}\n",
                rule.mode, rule.min_grade, rule.enabled, rule.locked, rule.matcher
            ));
        }
    }
    domain_sha256_hex(EFFECTIVE_PACKS_HASH_DOMAIN, material.as_bytes())
}

pub fn merge_local_policy_packs(
    mut current: Vec<PolicyPack>,
    draft: Vec<PolicyPack>,
) -> Vec<PolicyPack> {
    for pack in draft {
        if let Some(existing) = current.iter_mut().find(|existing| existing.id == pack.id) {
            *existing = pack;
        } else {
            current.push(pack);
        }
    }
    current
}

pub fn encode_pack_list_json(packs: &[PolicyPack]) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(packs).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn decode_pack_list_json(bytes: &[u8]) -> Result<Vec<PolicyPack>, StoreError> {
    serde_json::from_slice(bytes).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn encode_policy_status_json(
    status: &LocalPolicyStatusSnapshot,
) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(status).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn decode_policy_status_json(bytes: &[u8]) -> Result<LocalPolicyStatusSnapshot, StoreError> {
    serde_json::from_slice(bytes).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn encode_policy_rules_json(snap: &LocalPolicyRulesSnapshot) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(snap).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn decode_policy_rules_json(bytes: &[u8]) -> Result<LocalPolicyRulesSnapshot, StoreError> {
    serde_json::from_slice(bytes).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn encode_policy_mutation_json(
    result: &LocalPolicyMutationResult,
) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(result).map_err(|e| StoreError::Codec(e.to_string()))
}

pub fn decode_policy_mutation_json(bytes: &[u8]) -> Result<LocalPolicyMutationResult, StoreError> {
    serde_json::from_slice(bytes).map_err(|e| StoreError::Codec(e.to_string()))
}
