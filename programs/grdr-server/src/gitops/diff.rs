// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_core::policy::{lint_cedar_source_extended, render_rule_cedar, validate_cedar_rule};
use grdr_crypto::domain_sha256_hex;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::{ApprovalGrade, IdentityMode, Mode, PolicyPack, PolicyRule};
use grdr_proto::common::ErrorClass;
use uuid::Uuid;

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use super::diff_classify::{classify_rule_delta, locked_rule_unchanged, mode_rank};
use super::pack_edit::{
    delete_rule_from_packs, index_pack_rules, replace_pack, set_rule_mode, upsert_rule_into_packs,
};
use super::simulate::index_all_rules;
use super::types::{DiffEffect, PolicyChangeOp, PolicyDiffEntry, PolicyDiffSummary};

const HASH_DOMAIN: &str = "grdr-gitops-effective-hash-v1";
const RESERVED_BASE_PACK: &str = "grdr.base";

pub fn is_reserved_base_pack(pack_id: &str) -> bool {
    pack_id.trim().eq_ignore_ascii_case(RESERVED_BASE_PACK)
}

pub fn compute_effective_hash(packs: &[PolicyPack]) -> Result<String, ApiError> {
    let encoded = serde_json::to_vec(packs).map_err(|e| {
        ApiError::invalid_argument(
            CODE_INVALID_INPUT,
            "PACKS_NOT_SERIALISABLE",
            format!("Policy packs could not be serialised for hashing: {e}"),
            "Report this to the operator; the stored packs are malformed.",
        )
    })?;
    Ok(domain_sha256_hex(HASH_DOMAIN, &encoded))
}

pub fn validate_candidate_rule(pack_id: &str, rule: &PolicyRule) -> Result<(), String> {
    if is_reserved_base_pack(pack_id) {
        return Err(format!(
            "pack `{pack_id}` is reserved and cannot be modified or bypassed via PolicyChange"
        ));
    }
    let source = match rule.cedar.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw) => raw.to_owned(),
        None => render_rule_cedar(rule),
    };
    validate_cedar_rule(&source).map_err(|e| e.to_string())?;
    lint_cedar_source_extended(pack_id, &rule.id, &source, None, IdentityMode::Named)
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn compute_policy_diff(
    current_packs: &[PolicyPack],
    ops: &[PolicyChangeOp],
) -> Result<(PolicyDiffSummary, Vec<PolicyPack>, Vec<String>), ApiError> {
    compute_policy_diff_inner(current_packs, ops, true)
}

pub(crate) fn apply_policy_ops(
    current_packs: &[PolicyPack],
    ops: &[PolicyChangeOp],
) -> Result<(Vec<PolicyPack>, Vec<String>), ApiError> {
    let (_, next_packs, check_errors) = compute_policy_diff_inner(current_packs, ops, false)?;
    Ok((next_packs, check_errors))
}

fn compute_policy_diff_inner(
    current_packs: &[PolicyPack],
    ops: &[PolicyChangeOp],
    compute_hashes: bool,
) -> Result<(PolicyDiffSummary, Vec<PolicyPack>, Vec<String>), ApiError> {
    if ops.is_empty() {
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::InvalidArgument,
            grdr_code: CODE_INVALID_INPUT.into(),
            reason: "EMPTY_POLICY_CHANGE".into(),
            class: ErrorClass::Validation,
            message: "PolicyChange must contain at least one operation.".into(),
            fix: "Include at least one policy operation.".into(),
            metadata: BTreeMap::new(),
        }));
    }

    let before_hash = if compute_hashes {
        compute_effective_hash(current_packs)?
    } else {
        String::new()
    };
    let mut next_packs = current_packs.to_vec();
    let mut check_errors = Vec::new();
    let mut entries = Vec::new();
    let mut risk_reasons = Vec::new();
    let mut is_widening = false;
    let mut promotes_enforcement = false;

    for op in ops {
        let before_rules = index_all_rules(&next_packs);
        match op {
            PolicyChangeOp::UpsertRule {
                pack_id,
                id,
                title,
                description,
                mode,
                min_grade,
                matcher,
                reason_template,
                cedar,
                enabled,
            } => {
                if is_reserved_base_pack(pack_id) {
                    check_errors.push(format!(
                        "pack `{pack_id}` cannot be targeted by PolicyChange"
                    ));
                    continue;
                }
                let rule_id = id
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("rule-{}", Uuid::now_v7().simple()));
                let candidate = PolicyRule {
                    id: rule_id.clone(),
                    title: title.clone(),
                    description: description.clone(),
                    mode: *mode,
                    min_grade: min_grade.unwrap_or(ApprovalGrade::G1),
                    enabled: enabled.unwrap_or(true),
                    locked: false,
                    matcher: matcher.clone(),
                    hits: 0,
                    would_ask_hits: 0,
                    would_block_hits: 0,
                    reason_template: reason_template.clone(),
                    cedar: cedar.clone(),
                };
                if let Err(msg) = validate_candidate_rule(pack_id, &candidate) {
                    check_errors.push(format!("{rule_id}: {msg}"));
                }
                if let Some((prev_pack_id, prev_rule)) = before_rules.get(&rule_id) {
                    if prev_rule.locked {
                        check_errors.push(format!(
                            "{rule_id}: rule is locked by upstream layer {prev_pack_id}"
                        ));
                    }
                    let (effect, promo, widen_reason) = classify_rule_delta(prev_rule, &candidate);
                    if effect == DiffEffect::Widening {
                        is_widening = true;
                        if let Some(rsn) = widen_reason {
                            risk_reasons.push(rsn);
                        }
                    }
                    if promo {
                        promotes_enforcement = true;
                    }
                    entries.push(PolicyDiffEntry {
                        pack_id: pack_id.clone(),
                        rule_id: rule_id.clone(),
                        change_kind: "update_rule".into(),
                        previous_mode: Some(prev_rule.mode),
                        candidate_mode: Some(candidate.mode),
                        effect,
                        summary: format!(
                            "Updated rule {rule_id} ({:?} -> {:?})",
                            prev_rule.mode, candidate.mode
                        ),
                    });
                } else {
                    let promo =
                        matches!(candidate.mode, Mode::Ask | Mode::Block) && candidate.enabled;
                    if promo {
                        promotes_enforcement = true;
                        risk_reasons.push(format!(
                            "New enforcing rule {rule_id} ({:?})",
                            candidate.mode
                        ));
                    }
                    entries.push(PolicyDiffEntry {
                        pack_id: pack_id.clone(),
                        rule_id: rule_id.clone(),
                        change_kind: "create_rule".into(),
                        previous_mode: None,
                        candidate_mode: Some(candidate.mode),
                        effect: DiffEffect::Narrowing,
                        summary: format!("Created rule {rule_id} in {:?} mode", candidate.mode),
                    });
                }
                upsert_rule_into_packs(&mut next_packs, pack_id, candidate);
            }
            PolicyChangeOp::UpdateRuleMode { rule_id, mode } => {
                let Some((pack_id, prev_rule)) = before_rules.get(rule_id) else {
                    return Err(ApiError::new(ApiErrorInner {
                        code: ConnectCode::NotFound,
                        grdr_code: CODE_NOT_FOUND.into(),
                        reason: "RULE_NOT_FOUND".into(),
                        class: ErrorClass::NotFound,
                        message: format!("Rule `{rule_id}` does not exist."),
                        fix: "Provide an existing rule ID.".into(),
                        metadata: BTreeMap::new(),
                    }));
                };
                if prev_rule.locked {
                    check_errors.push(format!("{rule_id}: rule is locked in pack {pack_id}"));
                }
                let prev_rank = mode_rank(prev_rule.mode);
                let next_rank = mode_rank(*mode);
                let effect = if next_rank < prev_rank {
                    is_widening = true;
                    risk_reasons.push(format!(
                        "Mode relaxation on {rule_id}: {:?} -> {:?}",
                        prev_rule.mode, mode
                    ));
                    DiffEffect::Widening
                } else if next_rank > prev_rank {
                    if matches!(mode, Mode::Ask | Mode::Block) {
                        promotes_enforcement = true;
                        risk_reasons.push(format!(
                            "Enforcement promotion on {rule_id}: {:?} -> {:?}",
                            prev_rule.mode, mode
                        ));
                    }
                    DiffEffect::Narrowing
                } else {
                    DiffEffect::Neutral
                };
                set_rule_mode(&mut next_packs, rule_id, *mode);
                entries.push(PolicyDiffEntry {
                    pack_id: pack_id.clone(),
                    rule_id: rule_id.clone(),
                    change_kind: "update_mode".into(),
                    previous_mode: Some(prev_rule.mode),
                    candidate_mode: Some(*mode),
                    effect,
                    summary: format!("Rule {rule_id} mode {:?} -> {:?}", prev_rule.mode, mode),
                });
            }
            PolicyChangeOp::DeleteRule { rule_id } => {
                let Some((pack_id, prev_rule)) = before_rules.get(rule_id) else {
                    return Err(ApiError::new(ApiErrorInner {
                        code: ConnectCode::NotFound,
                        grdr_code: CODE_NOT_FOUND.into(),
                        reason: "RULE_NOT_FOUND".into(),
                        class: ErrorClass::NotFound,
                        message: format!("Rule `{rule_id}` does not exist."),
                        fix: "Provide an existing rule ID.".into(),
                        metadata: BTreeMap::new(),
                    }));
                };
                if prev_rule.locked {
                    return Err(ApiError::new(ApiErrorInner {
                        code: ConnectCode::FailedPrecondition,
                        grdr_code: CODE_CONFLICT.into(),
                        reason: "RULE_LOCKED".into(),
                        class: ErrorClass::Conflict,
                        message: format!("Locked rule `{rule_id}` cannot be deleted."),
                        fix: "Only unlocked organisation rules can be removed.".into(),
                        metadata: BTreeMap::new(),
                    }));
                }
                if prev_rule.enabled && mode_rank(prev_rule.mode) > 0 {
                    is_widening = true;
                    risk_reasons.push(format!(
                        "Deleting active rule {rule_id} ({:?})",
                        prev_rule.mode
                    ));
                }
                delete_rule_from_packs(&mut next_packs, rule_id);
                entries.push(PolicyDiffEntry {
                    pack_id: pack_id.clone(),
                    rule_id: rule_id.clone(),
                    change_kind: "delete_rule".into(),
                    previous_mode: Some(prev_rule.mode),
                    candidate_mode: None,
                    effect: if prev_rule.enabled && prev_rule.mode != Mode::Off {
                        DiffEffect::Widening
                    } else {
                        DiffEffect::Neutral
                    },
                    summary: format!("Deleted rule {rule_id}"),
                });
            }
            PolicyChangeOp::ReplacePackRules { pack_id, packs } => {
                if is_reserved_base_pack(pack_id) {
                    check_errors.push(format!(
                        "pack `{pack_id}` is reserved and cannot be replaced"
                    ));
                    continue;
                }
                let Some(replacement) = packs.iter().find(|p| &p.id == pack_id) else {
                    check_errors.push(format!("ReplacePackRules missing pack `{pack_id}`"));
                    continue;
                };
                for r in &replacement.rules {
                    if let Err(msg) = validate_candidate_rule(pack_id, r) {
                        check_errors.push(format!("{}: {msg}", r.id));
                    }
                }
                let pack_before = index_pack_rules(&next_packs, pack_id);
                let next_rules = index_pack_rules(std::slice::from_ref(replacement), pack_id);
                for (rid, prev_rule) in &pack_before {
                    if let Some(next_rule) = next_rules.get(rid) {
                        if prev_rule.locked && !locked_rule_unchanged(prev_rule, next_rule) {
                            check_errors.push(format!(
                                "{rid}: locked rule cannot be modified in pack {pack_id}"
                            ));
                        }
                        let (effect, promo, widen_reason) =
                            classify_rule_delta(prev_rule, next_rule);
                        if effect == DiffEffect::Widening {
                            is_widening = true;
                            if let Some(rsn) = widen_reason {
                                risk_reasons.push(rsn);
                            }
                        }
                        if promo {
                            promotes_enforcement = true;
                        }
                        entries.push(PolicyDiffEntry {
                            pack_id: pack_id.clone(),
                            rule_id: rid.clone(),
                            change_kind: "replace_pack_rule".into(),
                            previous_mode: Some(prev_rule.mode),
                            candidate_mode: Some(next_rule.mode),
                            effect,
                            summary: format!("Synchronized rule {rid} in pack {pack_id}"),
                        });
                    } else {
                        if prev_rule.locked {
                            check_errors.push(format!(
                                "{rid}: locked rule cannot be deleted from pack {pack_id}"
                            ));
                        }
                        if prev_rule.enabled && prev_rule.mode != Mode::Off {
                            is_widening = true;
                            risk_reasons.push(format!("Bundle removes active rule {rid}"));
                        }
                        entries.push(PolicyDiffEntry {
                            pack_id: pack_id.clone(),
                            rule_id: rid.clone(),
                            change_kind: "delete_rule".into(),
                            previous_mode: Some(prev_rule.mode),
                            candidate_mode: None,
                            effect: if prev_rule.enabled && prev_rule.mode != Mode::Off {
                                DiffEffect::Widening
                            } else {
                                DiffEffect::Neutral
                            },
                            summary: format!("Removed rule {rid} from pack {pack_id}"),
                        });
                    }
                }
                for (rid, next_rule) in &next_rules {
                    if !pack_before.contains_key(rid) {
                        if matches!(next_rule.mode, Mode::Ask | Mode::Block) && next_rule.enabled {
                            promotes_enforcement = true;
                        }
                        entries.push(PolicyDiffEntry {
                            pack_id: pack_id.clone(),
                            rule_id: rid.clone(),
                            change_kind: "create_rule".into(),
                            previous_mode: None,
                            candidate_mode: Some(next_rule.mode),
                            effect: DiffEffect::Narrowing,
                            summary: format!("Added rule {rid} to pack {pack_id}"),
                        });
                    }
                }
                replace_pack(&mut next_packs, replacement.clone());
            }
        }
    }

    let after_hash = if compute_hashes {
        compute_effective_hash(&next_packs)?
    } else {
        String::new()
    };
    let summary_effect = if is_widening {
        DiffEffect::Widening
    } else if entries.iter().any(|e| e.effect == DiffEffect::Narrowing) {
        DiffEffect::Narrowing
    } else {
        DiffEffect::Neutral
    };
    Ok((
        PolicyDiffSummary {
            is_widening,
            promotes_enforcement,
            effect: summary_effect,
            entries,
            effective_hash_before: before_hash,
            effective_hash_after: after_hash,
            risk_reasons,
        },
        next_packs,
        check_errors,
    ))
}
