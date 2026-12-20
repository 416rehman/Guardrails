// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime suppression and typed-tunable bridge for `SigmaDetectionEngine` (`D-54`).

use std::collections::BTreeMap;

use grdr_model::Suppression;
use jiff::Timestamp;

use crate::detect::suppression::{
    SuppressionMatchInput, match_and_count_suppression, observable_matches,
};
use crate::detect::tunables::{
    TunableKind, TunableLayerOverride, TunableValue, resolve_rule_tunables,
    sigma_rule_tunable_decls,
};
use crate::detect::types::{
    CorrelationSpec, DetectOutput, DetectState, EventView, SigmaRule, SuppressedMatchRecord,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineTuningState {
    pub suppressions: Vec<Suppression>,
    pub tunable_overrides: Vec<TunableLayerOverride>,
    pub device_groups: BTreeMap<String, Vec<String>>,
    /// Server wall clock for suppression expiry evaluation; falls back to `ev.observed_at` only in
    /// standalone unit tests that do not set it.
    pub clock_now: Option<Timestamp>,
}

impl EngineTuningState {
    pub fn set_suppressions(&mut self, suppressions: Vec<Suppression>) {
        self.suppressions = suppressions;
    }

    pub fn set_tunable_overrides(&mut self, overrides: Vec<TunableLayerOverride>) {
        self.tunable_overrides = overrides;
    }

    pub fn set_device_groups(&mut self, device_id: impl Into<String>, groups: Vec<String>) {
        self.device_groups.insert(device_id.into(), groups);
    }

    pub fn set_clock_now(&mut self, now: Timestamp) {
        self.clock_now = Some(now);
    }

    #[must_use]
    pub fn max_override_timespan_secs(&self) -> i64 {
        self.tunable_overrides
            .iter()
            .filter_map(|ov| match (&ov.name, &ov.value) {
                (name, TunableValue::DurationSecs(secs)) if name == "timespan_secs" => {
                    i64::try_from(*secs).ok()
                }
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn groups_for_device(&self, device_id: &str) -> &[String] {
        self.device_groups
            .get(device_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Checks active scoped suppressions before raising a finding. Returns true when suppressed.
    pub fn apply_suppression_for_event(
        &mut self,
        state: &mut DetectState,
        rule_id: &str,
        ev: &EventView<'_>,
        out: &mut DetectOutput,
    ) -> bool {
        if self.suppressions.is_empty() {
            return false;
        }
        let groups = self
            .device_groups
            .get(ev.device_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let input = SuppressionMatchInput {
            org_id: ev.organisation_id,
            rule_id,
            observable: ev.target,
            agent_type: ev.agent_name,
            device_id: ev.device_id,
            group_ids: groups,
            observed_at: self.clock_now.unwrap_or(ev.observed_at),
        };
        let Some(matched) = match_and_count_suppression(&mut self.suppressions, &input) else {
            return false;
        };
        let entry = state
            .suppressed_counts
            .entry(matched.suppression_id.clone())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        out.suppressed_matches.push(SuppressedMatchRecord {
            suppression_id: matched.suppression_id.clone(),
            rule_id: rule_id.to_owned(),
            org_id: ev.organisation_id.to_owned(),
            device_id: ev.device_id.to_owned(),
            agent_name: ev.agent_name.to_owned(),
            target: ev.target.to_owned(),
            observed_at: ev.observed_at,
        });
        true
    }

    /// Returns true when any list-exclusion tunable on `rule` excludes the current event.
    #[must_use]
    pub fn event_excluded_by_list_tunables(&self, rule: &SigmaRule, ev: &EventView<'_>) -> bool {
        if rule.tunables.is_empty() {
            return false;
        }
        let decls = sigma_rule_tunable_decls(rule);
        let groups = self.groups_for_device(ev.device_id);
        let resolved = resolve_rule_tunables(
            &rule.rule_id,
            &rule.title,
            &decls,
            &self.tunable_overrides,
            ev.organisation_id,
            groups,
            Some(ev.device_id),
        );
        for (decl, res) in decls.iter().zip(resolved.iter()) {
            let TunableKind::List {
                field,
                addition_is_looser: true,
                ..
            } = &decl.kind
            else {
                continue;
            };
            let TunableValue::List(items) = &res.effective_value else {
                continue;
            };
            if items.is_empty() {
                continue;
            }
            let candidate = match field.as_deref() {
                Some(f) => {
                    let Some(val) = ev.fields.get(f).copied() else {
                        continue;
                    };
                    val
                }
                None => ev.target,
            };
            if items.iter().any(|item| observable_matches(item, candidate)) {
                return true;
            }
        }
        false
    }

    /// Applies resolved `threshold` and `timespan_secs` tunables for this event's scope.
    #[must_use]
    pub fn effective_correlation_spec(
        &self,
        rule: &SigmaRule,
        base: &CorrelationSpec,
        ev: &EventView<'_>,
    ) -> CorrelationSpec {
        if self.tunable_overrides.is_empty() {
            return base.clone();
        }
        let decls = sigma_rule_tunable_decls(rule);
        let groups = self.groups_for_device(ev.device_id);
        let resolved = resolve_rule_tunables(
            &rule.rule_id,
            &rule.title,
            &decls,
            &self.tunable_overrides,
            ev.organisation_id,
            groups,
            Some(ev.device_id),
        );
        let mut eff = base.clone();
        for item in resolved {
            match (item.name.as_str(), item.effective_value) {
                ("threshold", TunableValue::Integer(v)) if v >= 1 => {
                    if let Ok(t) = u32::try_from(v) {
                        eff.threshold = t;
                    }
                }
                ("timespan_secs", TunableValue::DurationSecs(v)) if v >= 1 => {
                    eff.timespan_secs = v;
                }
                _ => {}
            }
        }
        eff
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use jiff::Timestamp;

    use grdr_model::{ActionClass, LayerKind, LayerLock, Mode, ProtoTimestamp, SuppressionScope};

    use crate::detect::engine::SigmaDetectionEngine;
    use crate::detect::suppression::{NewSuppressionParams, build_suppression};
    use crate::detect::tunables::{TunableLayerOverride, TunableValue};
    use crate::detect::types::{
        DeploymentScope, DetectOutput, DetectionEngine as _, EventView, HostProfile,
        VerifiedDetectionContent,
    };

    fn test_host() -> HostProfile {
        HostProfile {
            device_id: "dev-1".into(),
            device_name: "host-1".into(),
            organisation_id: "org-1".into(),
            scope: DeploymentScope::Any,
            provenance_grade: 3,
            expand_vars: BTreeMap::new(),
            model_audit_passed: true,
            remediate_approvers: BTreeMap::new(),
        }
    }

    fn test_event<'a>(
        device_id: &'a str,
        target: &'a str,
        observed_at: Timestamp,
        fields: BTreeMap<&'a str, &'a str>,
    ) -> EventView<'a> {
        EventView {
            event_id: "evt-1",
            session_id: "sess-1",
            root_session_id: "sess-1",
            organisation_id: "org-1",
            device_id,
            device_name: device_id,
            agent_name: "claude-code",
            observed_at,
            action_class: ActionClass::FileRead,
            category: "file_access",
            service: "grdr",
            target,
            provenance_grade: 3,
            fields,
            list_fields: BTreeMap::new(),
        }
    }

    #[test]
    fn suppression_blocks_finding_on_scoped_device_counts_repeats_and_fires_on_other_device() {
        let yaml = "title: AWS Cred Read\nid: 11111111-1111-4111-8111-111111111112\nauthor: test\nstatus: stable\nlogsource:\n  product: grdr\nx_grdr:\n  rule_id: det.cred.aws\n  finding_class: threat\n  ceiling: notify\ndetection:\n  sel:\n    action_class: file.read\n  condition: sel\n";
        let (mut engine, rep) = SigmaDetectionEngine::load(
            &VerifiedDetectionContent {
                pack_id: "org.test".into(),
                version: "1.0.0".into(),
                raw_rules_yaml: vec![yaml.into()],
                pack_mode: Mode::Watch,
            },
            &test_host(),
        )
        .expect("load");
        assert_eq!(rep.loaded_rules, vec!["det.cred.aws"]);

        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let sup = build_suppression(NewSuppressionParams {
            org_id: "org-1".into(),
            rule_id: "det.cred.aws".into(),
            scope: SuppressionScope {
                observable: Some("~/.aws/credentials".into()),
                device_id: Some("dev-1".into()),
                ..Default::default()
            },
            owner: "secops".into(),
            justification: "expected local sts read".into(),
            expires_at: Some(ProtoTimestamp {
                seconds: now.as_second() + 14 * 86_400,
                nanos: 0,
            }),
            approver_id: None,
            now,
        })
        .expect("build sup");
        let sup_id = sup.suppression_id.clone();
        engine.tuning_mut().set_suppressions(vec![sup]);

        let mut out = DetectOutput::default();
        let ev_dev1 = test_event(
            "dev-1",
            "/Users/alice/.aws/credentials",
            now,
            BTreeMap::new(),
        );
        engine.on_event(&ev_dev1, &mut out);
        engine.on_event(&ev_dev1, &mut out);
        assert!(
            out.findings.is_empty(),
            "dev-1 match must not raise Finding"
        );
        assert_eq!(out.suppressed_matches.len(), 2);
        assert_eq!(engine.tuning().suppressions[0].suppressed_count, 2);
        assert_eq!(engine.snapshot().suppressed_counts.get(&sup_id), Some(&2));

        let ev_dev2 = test_event("dev-2", "/Users/bob/.aws/credentials", now, BTreeMap::new());
        engine.on_event(&ev_dev2, &mut out);
        assert_eq!(
            out.findings.len(),
            1,
            "dev-2 match must still raise Finding"
        );
        assert_eq!(out.findings[0].device_id, "dev-2");
    }

    #[test]
    fn group_correlation_threshold_tunable_changes_trigger_for_that_group_only() {
        let yaml = "title: Burst File Reads\nid: 11111111-1111-4111-8111-111111111113\nauthor: test\nstatus: stable\nlogsource:\n  product: grdr\nx_grdr:\n  rule_id: det.burst.reads\n  finding_class: threat\n  ceiling: notify\ndetection:\n  sel:\n    action_class: file.read\n  condition: sel\ncorrelation:\n  type: event_count\n  group-by:\n    - device_id\n  timespan: 60s\n  condition:\n    gte: 2\n";
        let (mut engine, _) = SigmaDetectionEngine::load(
            &VerifiedDetectionContent {
                pack_id: "org.test".into(),
                version: "1.0.0".into(),
                raw_rules_yaml: vec![yaml.into()],
                pack_mode: Mode::Watch,
            },
            &test_host(),
        )
        .expect("load");
        engine
            .tuning_mut()
            .set_device_groups("dev-ml", vec!["group-ml".into()]);
        engine
            .tuning_mut()
            .set_device_groups("dev-std", vec!["group-std".into()]);
        engine
            .tuning_mut()
            .set_tunable_overrides(vec![TunableLayerOverride {
                org_id: "org-1".into(),
                rule_id: "det.burst.reads".into(),
                name: "threshold".into(),
                layer: LayerKind::Group,
                scope_id: Some("group-ml".into()),
                value: TunableValue::Integer(4),
                lock: LayerLock::Default,
                updated_by: Some("admin".into()),
                reason: Some("higher threshold for ML group".into()),
            }]);

        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut out_ml = DetectOutput::default();
        for i in 0..3 {
            let ev = test_event(
                "dev-ml",
                "a.txt",
                Timestamp::from_second(now.as_second() + i).unwrap(),
                BTreeMap::new(),
            );
            engine.on_event(&ev, &mut out_ml);
        }
        assert!(
            out_ml.findings.is_empty(),
            "group-ml threshold=4 should not fire at 3"
        );
        let ev4 = test_event(
            "dev-ml",
            "a.txt",
            Timestamp::from_second(now.as_second() + 3).unwrap(),
            BTreeMap::new(),
        );
        engine.on_event(&ev4, &mut out_ml);
        assert_eq!(
            out_ml.findings.len(),
            1,
            "group-ml threshold=4 must fire at 4"
        );

        let mut out_std = DetectOutput::default();
        for i in 0..2 {
            let ev = test_event(
                "dev-std",
                "a.txt",
                Timestamp::from_second(now.as_second() + i).unwrap(),
                BTreeMap::new(),
            );
            engine.on_event(&ev, &mut out_std);
        }
        assert_eq!(
            out_std.findings.len(),
            1,
            "group-std keeps default threshold=2"
        );
    }
}
