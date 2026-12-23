// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Persisted local policy revisions and shared IPC status/rules snapshots for `grdr-daemon` and `grdr`.

use std::collections::BTreeSet;

use grdr_crypto::domain_sha256_hex;
use grdr_model::{ActionClass, ApprovalGrade, Mode, PolicyPack, PolicyRule};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::StoreError;

const EFFECTIVE_PACKS_HASH_DOMAIN: &str = "grdr.policy.effective-packs.v2";
pub const MAX_LOCAL_POLICY_REVISIONS: usize = 64;
pub const MAX_DRAFT_PACKS: usize = 32;
pub const MAX_PACK_RULES: usize = 512;
pub const MAX_DECLARED_READS: usize = 128;
pub const MAX_RULE_ID_BYTES: usize = 128;
pub const MAX_PACK_META_BYTES: usize = 1024;
pub const MAX_RULE_TEXT_BYTES: usize = 4096;
pub const MAX_CEDAR_SOURCE_BYTES: usize = 65_536;
pub const MAX_DECLARED_READ_BYTES: usize = 256;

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

fn push_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn push_len_str(out: &mut Vec<u8>, value: &str) {
    push_len_bytes(out, value.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push(1);
            push_len_str(out, text);
        }
        None => out.push(0),
    }
}

fn push_str_slice(out: &mut Vec<u8>, values: &[String]) {
    let len = u64::try_from(values.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    for item in values {
        push_len_str(out, item);
    }
}

fn mode_tag(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

fn grade_tag(grade: ApprovalGrade) -> u8 {
    match grade {
        ApprovalGrade::G0 => 0,
        ApprovalGrade::G1 => 1,
        ApprovalGrade::G2 => 2,
        ApprovalGrade::G3 => 3,
    }
}

fn action_tag(action: ActionClass) -> u8 {
    match action {
        ActionClass::Exec => 0,
        ActionClass::FileRead => 1,
        ActionClass::FileWrite => 2,
        ActionClass::FileDelete => 3,
        ActionClass::NetConnect => 4,
        ActionClass::NetRequest => 5,
        ActionClass::LlmRequest => 6,
        ActionClass::McpConnect => 7,
        ActionClass::McpCall => 8,
        ActionClass::CredUse => 9,
        ActionClass::AgentSpawn => 10,
        ActionClass::ConfigChange => 11,
        ActionClass::Elevate => 12,
        ActionClass::UiAct => 13,
        ActionClass::DataFlow => 14,
    }
}

fn encode_canonical_rule(out: &mut Vec<u8>, rule: &PolicyRule) {
    push_len_str(out, &rule.id);
    push_len_str(out, &rule.title);
    push_len_str(out, &rule.description);
    out.push(mode_tag(rule.mode));
    out.push(grade_tag(rule.min_grade));
    out.push(u8::from(rule.enabled));
    out.push(u8::from(rule.locked));
    let actions_len = u64::try_from(rule.matcher.action_classes.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&actions_len.to_le_bytes());
    for action in &rule.matcher.action_classes {
        out.push(action_tag(*action));
    }
    push_str_slice(out, &rule.matcher.target_prefixes);
    push_str_slice(out, &rule.matcher.target_contains);
    push_str_slice(out, &rule.matcher.agents);
    push_len_str(out, &rule.reason_template);
    push_opt_str(out, rule.cedar.as_deref());
}

#[must_use]
pub fn compute_local_packs_hash(packs: &[PolicyPack]) -> String {
    let mut sorted_packs: Vec<&PolicyPack> = packs.iter().collect();
    sorted_packs.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.channel.cmp(&b.channel))
            .then_with(|| a.rules.len().cmp(&b.rules.len()))
    });
    let mut out = Vec::new();
    let packs_len = u64::try_from(sorted_packs.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&packs_len.to_le_bytes());
    for pack in sorted_packs {
        push_len_str(&mut out, &pack.id);
        push_len_str(&mut out, &pack.name);
        push_len_str(&mut out, &pack.description);
        push_len_str(&mut out, &pack.version);
        push_len_str(&mut out, &pack.channel);
        let reads_len = u64::try_from(pack.declared_reads.len()).unwrap_or(u64::MAX);
        out.extend_from_slice(&reads_len.to_le_bytes());
        for read in &pack.declared_reads {
            push_len_str(&mut out, read);
        }
        let mut sorted_rules: Vec<&PolicyRule> = pack.rules.iter().collect();
        sorted_rules.sort_by(|a, b| a.id.cmp(&b.id));
        let rules_len = u64::try_from(sorted_rules.len()).unwrap_or(u64::MAX);
        out.extend_from_slice(&rules_len.to_le_bytes());
        for rule in sorted_rules {
            encode_canonical_rule(&mut out, rule);
        }
    }
    domain_sha256_hex(EFFECTIVE_PACKS_HASH_DOMAIN, &out)
}

fn has_control_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub fn validate_policy_pack_structure(packs: &[PolicyPack]) -> Result<(), String> {
    let mut pack_ids = BTreeSet::new();
    let mut rule_ids = BTreeSet::new();
    for pack in packs {
        let pack_id = pack.id.trim();
        if pack_id.is_empty()
            || pack_id != pack.id
            || pack_id.len() > MAX_RULE_ID_BYTES
            || has_control_or_nul(pack_id)
            || pack_id.chars().any(char::is_whitespace)
        {
            return Err("invalid policy pack id".to_owned());
        }
        if !pack_ids.insert(pack_id) {
            return Err(format!("duplicate policy pack id `{pack_id}`"));
        }
        if pack.name.len() > MAX_PACK_META_BYTES
            || pack.description.len() > MAX_RULE_TEXT_BYTES
            || pack.version.len() > MAX_RULE_ID_BYTES
            || pack.channel.len() > MAX_RULE_ID_BYTES
        {
            return Err(format!("policy pack `{pack_id}` metadata exceeds size cap"));
        }
        if pack.declared_reads.len() > MAX_DECLARED_READS {
            return Err(format!(
                "policy pack `{pack_id}` exceeds max declared_reads ({MAX_DECLARED_READS})"
            ));
        }
        for read in &pack.declared_reads {
            let trimmed = read.trim();
            if trimmed.is_empty()
                || trimmed != read
                || trimmed == "*"
                || trimmed.len() > MAX_DECLARED_READ_BYTES
                || has_control_or_nul(trimmed)
            {
                return Err(format!(
                    "policy pack `{pack_id}` contains invalid declared_reads entry"
                ));
            }
        }
        if pack.rules.len() > MAX_PACK_RULES {
            return Err(format!(
                "policy pack `{pack_id}` exceeds max rules ({MAX_PACK_RULES})"
            ));
        }
        for rule in &pack.rules {
            let rule_id = rule.id.trim();
            if rule_id.is_empty()
                || rule_id != rule.id
                || rule_id.len() > MAX_RULE_ID_BYTES
                || has_control_or_nul(rule_id)
                || rule_id.chars().any(char::is_whitespace)
            {
                return Err(format!("policy pack `{pack_id}` contains invalid rule id"));
            }
            if !rule_ids.insert(rule_id) {
                return Err(format!("duplicate policy rule id `{rule_id}`"));
            }
            if rule.title.len() > MAX_PACK_META_BYTES
                || rule.description.len() > MAX_RULE_TEXT_BYTES
                || rule.reason_template.len() > MAX_RULE_TEXT_BYTES
            {
                return Err(format!("policy rule `{rule_id}` text exceeds size cap"));
            }
            if let Some(ref cedar) = rule.cedar
                && (cedar.trim().is_empty()
                    || cedar.len() > MAX_CEDAR_SOURCE_BYTES
                    || cedar.bytes().any(|b| b == 0))
            {
                return Err(format!("policy rule `{rule_id}` has invalid Cedar source"));
            }
        }
    }
    Ok(())
}

pub fn validate_restored_revisions(revisions: &[LocalPolicyRevision]) -> Result<(), String> {
    if revisions.len() > MAX_LOCAL_POLICY_REVISIONS {
        return Err("restored policy_revisions exceeds retention cap".to_owned());
    }
    let mut prev_rev = 0u64;
    for rev in revisions {
        if rev.revision == 0 || rev.revision <= prev_rev {
            return Err("restored policy_revisions numbers are not strictly monotonic".to_owned());
        }
        if rev.layer.trim().is_empty() || rev.packs.is_empty() {
            return Err(format!(
                "restored policy revision {} is missing layer or packs",
                rev.revision
            ));
        }
        validate_policy_pack_structure(&rev.packs).map_err(|err| {
            format!(
                "restored policy revision {} failed pack validation: {err}",
                rev.revision
            )
        })?;
        let expected_hash = compute_local_packs_hash(&rev.packs);
        if rev.effective_hash != expected_hash {
            return Err(format!(
                "restored policy revision {} failed effective_hash check",
                rev.revision
            ));
        }
        prev_rev = rev.revision;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::RuleMatch;

    fn sample_pack(id: &str, rule_id: &str) -> PolicyPack {
        PolicyPack {
            id: id.to_owned(),
            name: "Sample".to_owned(),
            description: "desc".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "local".to_owned(),
            rules: vec![PolicyRule {
                id: rule_id.to_owned(),
                title: "Title".to_owned(),
                description: "Rule desc".to_owned(),
                mode: Mode::Watch,
                min_grade: ApprovalGrade::G1,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: Vec::new(),
                    target_contains: vec!["curl".to_owned()],
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "reason".to_owned(),
                cedar: None,
            }],
            declared_reads: BTreeSet::new(),
            key_id: None,
            signature: None,
        }
    }

    #[test]
    fn canonical_hash_changes_for_every_semantic_field_and_rejects_duplicates() {
        let base = sample_pack("custom.one", "custom.r1");
        let h_base = compute_local_packs_hash(std::slice::from_ref(&base));

        let mut with_read = base.clone();
        with_read.declared_reads.insert("resource.host".to_owned());
        assert_ne!(h_base, compute_local_packs_hash(&[with_read]));

        let mut with_ver = base.clone();
        with_ver.version = "2.0.0".to_owned();
        assert_ne!(h_base, compute_local_packs_hash(&[with_ver]));

        let mut with_channel = base.clone();
        with_channel.channel = "fleet".to_owned();
        assert_ne!(h_base, compute_local_packs_hash(&[with_channel]));

        let mut with_title = base.clone();
        with_title.rules[0].title = "Other title".to_owned();
        assert_ne!(h_base, compute_local_packs_hash(&[with_title]));

        let mut with_reason = base.clone();
        with_reason.rules[0].reason_template = "Other reason".to_owned();
        assert_ne!(h_base, compute_local_packs_hash(&[with_reason]));

        let mut with_locked = base.clone();
        with_locked.rules[0].locked = true;
        assert_ne!(h_base, compute_local_packs_hash(&[with_locked]));

        let dup_pack = vec![base.clone(), base.clone()];
        assert!(validate_policy_pack_structure(&dup_pack).is_err());

        let mut dup_rule = base.clone();
        dup_rule.rules.push(base.rules[0].clone());
        assert!(validate_policy_pack_structure(&[dup_rule]).is_err());

        let mut wildcard = base.clone();
        wildcard.declared_reads.insert("*".to_owned());
        assert!(validate_policy_pack_structure(&[wildcard]).is_err());
    }

    #[test]
    fn restored_revision_validator_rejects_tampered_or_non_monotonic_entries() {
        let pack = sample_pack("custom.one", "custom.r1");
        let hash = compute_local_packs_hash(std::slice::from_ref(&pack));
        let rev = LocalPolicyRevision {
            revision: 1,
            layer: "user".to_owned(),
            effective_hash: hash,
            summary: "ok".to_owned(),
            origin: PolicyRevisionOrigin::Baseline,
            created_at: Timestamp::UNIX_EPOCH,
            packs: vec![pack],
        };
        assert!(validate_restored_revisions(std::slice::from_ref(&rev)).is_ok());

        let mut bad_hash = rev.clone();
        bad_hash.effective_hash = "deadbeef".to_owned();
        assert!(validate_restored_revisions(&[bad_hash]).is_err());

        let dup_rev = vec![rev.clone(), rev];
        assert!(validate_restored_revisions(&dup_rev).is_err());

        let mut dup_rule_pack = sample_pack("custom.dup", "custom.r1");
        dup_rule_pack.rules.push(dup_rule_pack.rules[0].clone());
        let dup_rule_rev = LocalPolicyRevision {
            revision: 2,
            layer: "user".to_owned(),
            effective_hash: compute_local_packs_hash(std::slice::from_ref(&dup_rule_pack)),
            summary: "dup rule".to_owned(),
            origin: PolicyRevisionOrigin::Baseline,
            created_at: Timestamp::UNIX_EPOCH,
            packs: vec![dup_rule_pack],
        };
        assert!(validate_restored_revisions(&[dup_rule_rev]).is_err());
    }
}
