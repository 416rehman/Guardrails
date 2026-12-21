// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pack-size validation and rule compilation helpers for `SigmaDetectionEngine` (`D-09`, `D-54`).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use grdr_schema::limits::load_embedded_limits;

use crate::detect::engine::SKIP_REASON_PLACEMENT;
use crate::detect::eval::{CompiledSigmaRule, compile_sigma_rule, scope_permits_rule};
use crate::detect::sigma::parse_sigma_rule_for_pack;
use crate::detect::types::{
    DetectError, HostProfile, LoadReport, SigmaStatus, SkippedRule, VerifiedDetectionContent,
};

const BYTES_PER_MIB: usize = 1_048_576;

pub(crate) struct CompiledPack {
    pub(crate) rules: Vec<CompiledSigmaRule>,
    pub(crate) loaded_ids: BTreeSet<String>,
    pub(crate) report: LoadReport,
    pub(crate) max_rule_timespan_secs: i64,
}

fn detections_max_mb_cached() -> usize {
    static MAX_MB: OnceLock<usize> = OnceLock::new();
    *MAX_MB.get_or_init(|| {
        load_embedded_limits()
            .ok()
            .and_then(|l| usize::try_from(l.packs.detections_max_mb).ok())
            .unwrap_or(4)
    })
}

pub(crate) fn compile_detection_pack(
    content: &VerifiedDetectionContent,
    host: &HostProfile,
    verified_rule_digests: Option<&BTreeSet<String>>,
    include_deprecated: bool,
) -> Result<CompiledPack, DetectError> {
    let max_mb = detections_max_mb_cached();
    let max_bytes = max_mb.saturating_mul(BYTES_PER_MIB);
    let total_bytes: usize = content.raw_rules_yaml.iter().map(String::len).sum();
    if total_bytes > max_bytes {
        return Err(DetectError::InvalidRule(format!(
            "detection pack size ({total_bytes} bytes) exceeds schema limit {max_bytes} bytes"
        )));
    }

    let mut rules = Vec::new();
    let mut loaded_ids = BTreeSet::new();
    let mut report = LoadReport::default();
    let mut max_span: i64 = 3_600;

    for (idx, raw) in content.raw_rules_yaml.iter().enumerate() {
        match parse_sigma_rule_for_pack(raw, &content.pack_id, verified_rule_digests) {
            Ok(rule) => {
                if rule.status == SigmaStatus::Deprecated && !include_deprecated {
                    report.skipped_rules.push(SkippedRule {
                        rule_id: rule.rule_id,
                        reason: "could not evaluate: deprecated rules are replay-only".into(),
                    });
                    continue;
                }
                if !scope_permits_rule(host.scope, rule.scope) {
                    report.skipped_rules.push(SkippedRule {
                        rule_id: rule.rule_id,
                        reason: SKIP_REASON_PLACEMENT.into(),
                    });
                    continue;
                }
                if !loaded_ids.insert(rule.rule_id.clone()) {
                    report.skipped_rules.push(SkippedRule {
                        rule_id: rule.rule_id,
                        reason: "could not evaluate: duplicate rule_id".into(),
                    });
                    continue;
                }
                match compile_sigma_rule(&rule, host) {
                    Ok(compiled) => {
                        if let Some(corr) = &compiled.rule.correlation {
                            let span_i64 = i64::try_from(corr.timespan_secs).unwrap_or(i64::MAX);
                            max_span = max_span.max(span_i64);
                        }
                        report.loaded_rules.push(compiled.rule.rule_id.clone());
                        rules.push(compiled);
                    }
                    Err(err) => {
                        loaded_ids.remove(&rule.rule_id);
                        report.skipped_rules.push(SkippedRule {
                            rule_id: rule.rule_id,
                            reason: format!("could not evaluate: {err}"),
                        });
                    }
                }
            }
            Err(err) => {
                report.skipped_rules.push(SkippedRule {
                    rule_id: format!("rule-index-{idx}"),
                    reason: format!("could not evaluate: {err}"),
                });
            }
        }
    }

    Ok(CompiledPack {
        rules,
        loaded_ids,
        report,
        max_rule_timespan_secs: max_span,
    })
}
