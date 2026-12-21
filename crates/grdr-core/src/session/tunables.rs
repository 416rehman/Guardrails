// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed tunables for session rules (such as `grdr.destructive.mass-change`) (`D-54`).

use crate::detect::suppression::detect_tuning_limits;
use crate::detect::tunables::{
    ResolvedTunable, TunableDecl, TunableKind, TunableLayerOverride, TunableValue,
    resolve_rule_tunables,
};
use crate::session::baseline::MassChangeLimits;
use crate::session::rules::{SessionRuleSet, SessionRuleSpec};

const MASS_CHANGE_RULE_ID: &str = "grdr.destructive.mass-change";

/// Declares typed tunables derived from a session rule specification and `contracts/limits.toml`.
#[must_use]
pub fn session_rule_tunable_decls(rule: &SessionRuleSpec) -> Vec<TunableDecl> {
    let limits = detect_tuning_limits();
    let mut decls = Vec::new();
    if let Some(count) = rule.count_threshold {
        let max_i = i64::try_from(limits.tunable_max_int_value)
            .unwrap_or(i64::MAX)
            .max(i64::from(count));
        decls.push(TunableDecl {
            name: "count_threshold".into(),
            description: "Matching action count within the rolling window before this rule fires."
                .into(),
            kind: TunableKind::Integer {
                default: i64::from(count),
                min: 1,
                max: max_i,
                higher_is_looser: true,
            },
        });
    }
    if let Some(window) = rule.window_secs {
        let max_d = limits.tunable_max_duration_secs.max(window);
        decls.push(TunableDecl {
            name: "window_secs".into(),
            description: "Rolling time window in seconds for counting matching actions.".into(),
            kind: TunableKind::DurationSecs {
                default: window,
                min: 1,
                max: max_d,
                higher_is_looser: false,
            },
        });
    }
    if let Some(risk) = rule.min_risk_score {
        decls.push(TunableDecl {
            name: "min_risk_score".into(),
            description: "Minimum target risk score required before this session rule escalates."
                .into(),
            kind: TunableKind::Integer {
                default: i64::from(risk),
                min: 0,
                max: 100,
                higher_is_looser: true,
            },
        });
    }
    decls
}

#[must_use]
pub fn resolve_session_rule_tunables(
    ruleset: &SessionRuleSet,
    overrides: &[TunableLayerOverride],
    org_id: &str,
    group_ids: &[String],
    device_id: Option<&str>,
) -> Vec<ResolvedTunable> {
    let mut out = Vec::new();
    for rule in &ruleset.rules {
        let decls = session_rule_tunable_decls(rule);
        if decls.is_empty() {
            continue;
        }
        out.extend(resolve_rule_tunables(
            &rule.id,
            &rule.reason,
            &decls,
            overrides,
            org_id,
            group_ids,
            device_id,
        ));
    }
    out
}

/// Returns a copy of `base` with all resolved per-layer tunables applied for `(org, groups, device)`.
#[must_use]
pub fn apply_tunables_to_session_ruleset(
    base: &SessionRuleSet,
    overrides: &[TunableLayerOverride],
    org_id: &str,
    group_ids: &[String],
    device_id: Option<&str>,
) -> SessionRuleSet {
    if overrides.is_empty() {
        return base.clone();
    }
    let mut rules = Vec::with_capacity(base.rules.len());
    for rule in &base.rules {
        let decls = session_rule_tunable_decls(rule);
        let mut tuned = rule.clone();
        if !decls.is_empty() {
            let resolved = resolve_rule_tunables(
                &rule.id,
                &rule.reason,
                &decls,
                overrides,
                org_id,
                group_ids,
                device_id,
            );
            for item in resolved {
                match (item.name.as_str(), item.effective_value) {
                    ("count_threshold", TunableValue::Integer(v)) if v >= 1 => {
                        if let Ok(c) = u32::try_from(v) {
                            tuned.count_threshold = Some(c);
                        }
                    }
                    ("window_secs", TunableValue::DurationSecs(v)) if v >= 1 => {
                        tuned.window_secs = Some(v);
                    }
                    ("min_risk_score", TunableValue::Integer(v)) if v >= 0 => {
                        if let Ok(r) = u32::try_from(v) {
                            tuned.min_risk_score = Some(r);
                        }
                    }
                    _ => {}
                }
            }
        }
        rules.push(tuned);
    }
    SessionRuleSet {
        pack_id: base.pack_id.clone(),
        rules,
        label_scopes: base.label_scopes.clone(),
    }
}

/// Extracts effective `(count_threshold, window_secs)` for `grdr.destructive.mass-change`.
#[must_use]
pub fn mass_change_limits_from_ruleset(ruleset: &SessionRuleSet) -> MassChangeLimits {
    let fallback = MassChangeLimits::default();
    let Some(rule) = ruleset.rules.iter().find(|r| r.id == MASS_CHANGE_RULE_ID) else {
        return fallback;
    };
    MassChangeLimits {
        threshold: rule
            .count_threshold
            .and_then(|c| usize::try_from(c).ok())
            .filter(|&c| c > 0)
            .unwrap_or(fallback.threshold),
        window_secs: rule
            .window_secs
            .and_then(|w| i64::try_from(w).ok())
            .filter(|&w| w > 0)
            .unwrap_or(fallback.window_secs),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use jiff::Timestamp;

    use grdr_model::{ActionAttempt, ActionClass, ControlPoint, LayerKind, LayerLock, Verdict};

    use super::*;
    use crate::analyze::classify_target;
    use crate::session::SessionRuleState;

    fn write_attempt(idx: usize, session_id: &str, device_id: &str) -> ActionAttempt {
        let target = format!("/workspace/gen/file_{idx}.rs");
        ActionAttempt {
            id: format!("att-{idx}"),
            session_id: session_id.into(),
            device_id: device_id.into(),
            device_name: device_id.into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileWrite,
            control_point: ControlPoint::Hook,
            target: target.clone(),
            summary: target,
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
            ..Default::default()
        }
    }

    fn tripped_after(rules: &Arc<SessionRuleSet>, device: &str, writes: usize) -> bool {
        let session = format!("sess-{device}");
        let mut state = SessionRuleState::with_rules(session.clone(), Some(rules.clone()));
        for i in 0..writes {
            let att = write_attempt(i, &session, device);
            let analysis = classify_target(att.action_class, &att.target);
            state.record_outcome(&att, &analysis, Verdict::Allow);
        }
        let probe = write_attempt(writes, &session, device);
        let analysis = classify_target(probe.action_class, &probe.target);
        state
            .pre_evaluate_verdict_escalation(&probe, &analysis)
            .is_some_and(|esc| esc.rule_id == MASS_CHANGE_RULE_ID && esc.verdict == Verdict::Deny)
    }

    fn group_override(value: i64) -> TunableLayerOverride {
        TunableLayerOverride {
            org_id: "org-1".into(),
            rule_id: MASS_CHANGE_RULE_ID.into(),
            name: "count_threshold".into(),
            layer: LayerKind::Group,
            scope_id: Some("group-codegen".into()),
            value: TunableValue::Integer(value),
            lock: LayerLock::Default,
            updated_by: Some("admin".into()),
            reason: Some("codegen team touches up to 350 files".into()),
        }
    }

    #[test]
    fn mass_change_count_threshold_400_changes_trigger_only_for_that_group() {
        let base = SessionRuleSet::load_default_dynamic();
        let overrides = [group_override(400)];
        let codegen = Arc::new(apply_tunables_to_session_ruleset(
            &base,
            &overrides,
            "org-1",
            &["group-codegen".into()],
            Some("dev-cg"),
        ));
        let other = Arc::new(apply_tunables_to_session_ruleset(
            &base,
            &overrides,
            "org-1",
            &["group-default".into()],
            Some("dev-def"),
        ));

        assert!(
            !tripped_after(&codegen, "dev-cg", 250),
            "threshold 400 must not trip at 250 writes"
        );
        assert!(
            tripped_after(&codegen, "dev-cg", 400),
            "threshold 400 must trip at 400 writes"
        );
        assert!(
            tripped_after(&other, "dev-def", 200),
            "another group keeps the pack default of 200"
        );
        assert!(!tripped_after(&other, "dev-def", 150));
    }

    #[test]
    fn resolved_limits_follow_the_pack_when_nothing_is_overridden() {
        let base = SessionRuleSet::load_default_dynamic();
        assert_eq!(
            mass_change_limits_from_ruleset(&base),
            MassChangeLimits::default()
        );
    }
}
