// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Review Queue cluster aggregation and policy-risk labelling helpers (`D-55`).

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_crypto::sha256_hex;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::proto_conv::mode_to_proto;
use grdr_model::{CodedError, Mode, Verdict};
use grdr_proto::api::surfaces::ReviewCluster;
use grdr_proto::common::ReviewClusterStatus;
use grdr_proto::wire_lookup::wire_name_of;
use grdr_review::{ChangeRisk, diff_policy_packs};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::store::StoreData;
use crate::store::surfaces_exports::org_owns_record;
use crate::store::surfaces_suppressions::has_active_suppression;
use crate::store::surfaces_types::ReviewDecisionState;
use crate::store::surfaces_why::resolve_rule_meta;

struct ClusterAccum {
    id: String,
    bucket: &'static str,
    score: u32,
    rule_id: String,
    rule_title: String,
    observable_digest: String,
    agent_name: String,
    device_id: String,
    device_name: String,
    session_id: String,
    receipt_ref: String,
    occurrence_count: u32,
    latest_timestamp: Timestamp,
    raw_target: String,
    target_preview: String,
    current_mode: Mode,
    suggested_mode: Mode,
    reason: String,
}

pub(super) fn review_override_key(tenant_id: &str, cluster_id: &str) -> String {
    format!("{tenant_id}::{cluster_id}")
}

pub(super) fn sha256_prefix(seed: &str) -> String {
    sha256_hex(seed.as_bytes()).chars().take(12).collect()
}

pub(super) fn build_review_clusters(
    data: &StoreData,
    tenant_id: &str,
    local: bool,
) -> Result<Vec<ReviewCluster>, CodedError> {
    let org_packs = data.packs_for(tenant_id);
    let mut rules_by_id = BTreeMap::new();
    for pack in org_packs {
        for rule in &pack.rules {
            rules_by_id.insert(rule.id.as_str(), rule);
        }
    }
    let attempt_by_key: BTreeMap<(&str, &str, &str), _> = data
        .attempts
        .iter()
        .filter(|a| org_owns_record(data, tenant_id, &a.session_id, &a.device_id, local))
        .map(|a| {
            (
                (a.id.as_str(), a.device_id.as_str(), a.session_id.as_str()),
                a,
            )
        })
        .collect();

    let mut groups: BTreeMap<String, ClusterAccum> = BTreeMap::new();

    for receipt in &data.receipts {
        if !org_owns_record(
            data,
            tenant_id,
            &receipt.session_id,
            &receipt.device_id,
            local,
        ) {
            continue;
        }
        let Some(attempt) = attempt_by_key.get(&(
            receipt.attempt_id.as_str(),
            receipt.device_id.as_str(),
            receipt.session_id.as_str(),
        )) else {
            continue;
        };
        let rule_id = receipt
            .rule_id
            .as_deref()
            .unwrap_or("essentials.baseline-activity");
        let rule_meta = rules_by_id.get(rule_id).copied();
        let (_, rule_title) = resolve_rule_meta(data, tenant_id, local, rule_id, receipt.verdict);
        let current_mode = receipt
            .mode_applied
            .or_else(|| rule_meta.map(|r| r.mode))
            .unwrap_or(Mode::Watch);

        let target_norm = sanitize_inert_text(&attempt.target);
        let key = format!("{rule_id}::{}::{target_norm}", attempt.agent_name);
        let digest = sha256_prefix(&key);

        let (bucket, base_score, suggested_mode) = match receipt.verdict {
            Verdict::Deny => ("worth_a_look", 92_u32, Mode::Block),
            Verdict::StepUp | Verdict::Modify | Verdict::Defer => {
                ("worth_a_look", 78_u32, Mode::Ask)
            }
            Verdict::Allow if receipt.mode_applied == Some(Mode::Watch) => {
                ("worth_a_look", 74_u32, Mode::Ask)
            }
            Verdict::Allow if receipt.rule_id.is_some() => ("routine", 42_u32, current_mode),
            Verdict::Allow => ("noise", 14_u32, Mode::Off),
        };

        let entry = groups.entry(key).or_insert_with(|| ClusterAccum {
            id: format!("rev-{digest}"),
            bucket,
            score: base_score,
            rule_id: rule_id.to_owned(),
            rule_title,
            observable_digest: digest,
            agent_name: sanitize_inert_text(&attempt.agent_name),
            device_id: attempt.device_id.clone(),
            device_name: sanitize_inert_text(&attempt.device_name),
            session_id: attempt.session_id.clone(),
            receipt_ref: receipt.receipt_id.clone(),
            occurrence_count: 0,
            latest_timestamp: receipt.decided_at,
            raw_target: attempt.target.clone(),
            target_preview: target_norm.clone(),
            current_mode,
            suggested_mode,
            reason: sanitize_inert_text(&receipt.reason),
        });

        entry.occurrence_count = entry.occurrence_count.saturating_add(1);
        if receipt.decided_at >= entry.latest_timestamp {
            entry.latest_timestamp = receipt.decided_at;
            entry.receipt_ref = receipt.receipt_id.clone();
        }
        entry.score = entry.score.max(base_score).saturating_add(2).min(99);
    }

    let base_pack = org_packs.first();
    let mut out: Vec<ReviewCluster> = groups
        .into_values()
        .map(|acc| {
            let risk_label = assess_suggestion_risk(base_pack, &acc.rule_id, acc.suggested_mode);
            let override_entry = data
                .surfaces
                .review_overrides
                .get(&review_override_key(tenant_id, &acc.id));
            let is_suppressed = has_active_suppression(
                data,
                tenant_id,
                &acc.rule_id,
                &acc.agent_name,
                &acc.device_id,
                &acc.raw_target,
                Timestamp::now(),
            );
            let status_enum = match override_entry.map(|o| o.status) {
                None | Some(ReviewDecisionState::Open | ReviewDecisionState::Suppressed)
                    if is_suppressed =>
                {
                    ReviewClusterStatus::Suppressed
                }
                None | Some(ReviewDecisionState::Open | ReviewDecisionState::Suppressed) => {
                    ReviewClusterStatus::Open
                }
                Some(ReviewDecisionState::Promoted) => ReviewClusterStatus::Promoted,
                Some(ReviewDecisionState::Dismissed) => ReviewClusterStatus::Dismissed,
                Some(ReviewDecisionState::Escalated) => ReviewClusterStatus::Escalated,
            };

            Ok(ReviewCluster {
                id: acc.id,
                bucket: acc.bucket.to_owned(),
                score: acc.score,
                rule_id: acc.rule_id,
                rule_title: acc.rule_title,
                observable_digest: acc.observable_digest,
                agent_name: acc.agent_name,
                device_id: acc.device_id,
                device_name: acc.device_name,
                session_id: acc.session_id,
                receipt_ref: acc.receipt_ref,
                occurrence_count: acc.occurrence_count,
                latest_timestamp: acc.latest_timestamp.to_string(),
                target_preview: acc.target_preview,
                current_mode: mode_str(acc.current_mode)?.to_owned(),
                suggested_mode: mode_str(acc.suggested_mode)?.to_owned(),
                risk_label,
                status: status_enum.into(),
                reason: acc.reason,
                note: override_entry.map(|o| o.note.clone()).unwrap_or_default(),
                ..Default::default()
            })
        })
        .collect::<Result<_, CodedError>>()?;

    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.occurrence_count.cmp(&a.occurrence_count))
    });
    Ok(out)
}

fn assess_suggestion_risk(
    base_pack: Option<&grdr_model::PolicyPack>,
    rule_id: &str,
    suggested: Mode,
) -> String {
    let Some(base) = base_pack else {
        return "Neutral".to_owned();
    };
    let mut candidate = base.clone();
    if let Some(rule) = candidate.rules.iter_mut().find(|r| r.id == rule_id) {
        rule.mode = suggested;
    } else {
        return "Neutral".to_owned();
    }
    match diff_policy_packs(base, &candidate) {
        Ok(diff) => match diff.overall_risk {
            ChangeRisk::FloorViolation => "Floor locked".to_owned(),
            ChangeRisk::Widening => "Step-up approval required".to_owned(),
            ChangeRisk::Narrowing => "Tightening change".to_owned(),
            ChangeRisk::Neutral => "Neutral".to_owned(),
        },
        Err(_) => "Review required".to_owned(),
    }
}

fn mode_str(mode: Mode) -> Result<&'static str, CodedError> {
    mode_to_proto(mode)
        .as_known()
        .and_then(wire_name_of)
        .ok_or_else(|| {
            CodedError::new(
                CODE_STORE_CORRUPT,
                format!("Mode {mode:?} has no wire name in the contract."),
                "Rebuild from a consistent contract.",
            )
        })
}
