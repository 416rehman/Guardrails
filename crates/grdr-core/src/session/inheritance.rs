// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Monotonic lineage-scoped label inheritance and effective label views for `SessionRuleState`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::SessionLabel;

use crate::detect::types::DetectError;

use super::SessionRuleState;
use super::baseline::MassChangeBreakerState;
use super::file_labels::collect_enforcing_labels_from_parts;
use super::rules::{DynamicLabelKey, SessionRuleSet};

const EMBEDDED_SESSION_LABEL_SCOPES_YAML: &str =
    include_str!("../../../../packs/rules/session-label-scopes.yaml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LabelScope {
    #[default]
    Session,
    Lineage,
}

impl core::fmt::Debug for SessionRuleState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionRuleState")
            .field("session_id", &self.session_id)
            .field("parent_session_id", &self.parent_session_id)
            .field("root_session_id", &self.root_session_id)
            .field("labels", &self.labels)
            .field("inherited_labels", &self.inherited_labels)
            .field("extra_labels_count", &self.extra_labels.len())
            .field(
                "inherited_extra_labels_count",
                &self.inherited_extra_labels.len(),
            )
            .field("advisory_labels_count", &self.advisory_labels.len())
            .field("taint", &self.taint)
            .field("bulk_mutations_count", &self.bulk_mutations.len())
            .field("latest_ts_sec", &self.latest_ts_sec)
            .field("breaker_state", &self.breaker_state)
            .field("denial_count", &self.denial_count)
            .field("step_up_count", &self.step_up_count)
            .field("event_seq", &self.event_seq)
            .finish()
    }
}

impl SessionRuleState {
    /// Returns the union of session-local and inherited lineage labels.
    #[must_use]
    pub fn effective_labels(&self) -> BTreeSet<SessionLabel> {
        let mut combined = self.labels.clone();
        combined.extend(self.inherited_labels.iter().copied());
        combined
    }

    /// Returns the union of session-local and inherited lineage extra label names.
    #[must_use]
    pub fn effective_extra_labels(&self) -> BTreeSet<String> {
        let mut combined = self.extra_labels.clone();
        combined.extend(self.inherited_extra_labels.iter().cloned());
        combined
    }

    /// True while the session holds any label, taint axis or tripped breaker that policy reads.
    #[must_use]
    pub fn carries_active_labels(&self) -> bool {
        !(self.labels.is_empty()
            && self.inherited_labels.is_empty()
            && self.extra_labels.is_empty()
            && self.inherited_extra_labels.is_empty()
            && self.taint.integrity.is_empty()
            && self.taint.confidentiality.is_empty()
            && self.breaker_state == MassChangeBreakerState::Normal)
    }

    #[must_use]
    pub fn has_effective_label(&self, label: SessionLabel) -> bool {
        self.labels.contains(&label) || self.inherited_labels.contains(&label)
    }

    /// Copies lineage-scoped labels down an observed parent-to-child session edge.
    /// Inherited labels are monotonic on the child and cannot be cleared locally.
    pub fn inherit_lineage_labels_from(
        &mut self,
        parent: &SessionRuleState,
        rules: &SessionRuleSet,
    ) -> bool {
        let mut changed = false;
        if self.parent_session_id.is_none() && !parent.session_id.is_empty() {
            self.parent_session_id = Some(parent.session_id.clone());
            changed = true;
        }
        if self.root_session_id.is_none() {
            let root = parent
                .root_session_id
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    if parent.session_id.is_empty() {
                        None
                    } else {
                        Some(parent.session_id.clone())
                    }
                });
            if root.is_some() {
                self.root_session_id = root;
                changed = true;
            }
        }
        for label in parent.labels.iter().chain(parent.inherited_labels.iter()) {
            if rules.is_lineage_scoped_core(*label) && self.inherited_labels.insert(*label) {
                changed = true;
            }
        }
        for name in parent
            .extra_labels
            .iter()
            .chain(parent.inherited_extra_labels.iter())
        {
            if rules.is_lineage_scoped_named(name)
                && self.inherited_extra_labels.insert(name.clone())
            {
                changed = true;
            }
        }
        let taint_labels = collect_enforcing_labels_from_parts(
            &BTreeSet::new(),
            &BTreeSet::new(),
            &parent.taint,
            MassChangeBreakerState::Normal,
        );
        for name in taint_labels {
            if rules.is_lineage_scoped_named(&name) && self.inherited_extra_labels.insert(name) {
                changed = true;
            }
        }
        changed
    }
}

impl SessionRuleSet {
    /// Parses a `grdr.session-label-scopes.v1` YAML document declaring lineage vs session label scopes.
    pub fn parse_label_scopes_yaml(
        raw_yaml: &str,
    ) -> Result<BTreeMap<String, LabelScope>, DetectError> {
        let doc = parse_yaml(raw_yaml)?;
        let format = doc
            .get("format")
            .and_then(YamlValue::as_str)
            .ok_or_else(|| DetectError::InvalidRule("label scopes missing `format`".into()))?;
        if format.trim() != "grdr.session-label-scopes.v1" {
            return Err(DetectError::InvalidRule(format!(
                "unsupported label scopes format `{format}`"
            )));
        }
        let labels_val = doc.get("labels").ok_or_else(|| {
            DetectError::InvalidRule("session label scopes missing `labels` map".into())
        })?;
        parse_label_scopes_value(labels_val)
    }

    #[must_use]
    pub const fn canonical_core_label_name(label: SessionLabel) -> &'static str {
        match label {
            SessionLabel::CredentialAccessed => "credential-accessed",
            SessionLabel::UntrustedWebFetched => "untrusted-web-fetched",
            SessionLabel::RepeatedDenials => "repeated-denials",
            SessionLabel::TaintedExfilRisk => "tainted-exfil-risk",
        }
    }

    #[must_use]
    pub fn scope_for_core_label(&self, label: SessionLabel) -> LabelScope {
        self.scope_for_named_label(Self::canonical_core_label_name(label))
    }

    #[must_use]
    pub fn scope_for_named_label(&self, name: &str) -> LabelScope {
        let key = normalize_label_scope_key(name);
        self.label_scopes
            .get(&key)
            .copied()
            .unwrap_or(LabelScope::Session)
    }

    #[must_use]
    pub fn is_lineage_scoped_core(&self, label: SessionLabel) -> bool {
        self.scope_for_core_label(label) == LabelScope::Lineage
    }

    #[must_use]
    pub fn is_lineage_scoped_named(&self, name: &str) -> bool {
        self.scope_for_named_label(name) == LabelScope::Lineage
    }
}

pub(super) fn load_embedded_label_scopes(
    target: &mut BTreeMap<String, LabelScope>,
) -> Result<(), DetectError> {
    let scopes = SessionRuleSet::parse_label_scopes_yaml(EMBEDDED_SESSION_LABEL_SCOPES_YAML)?;
    merge_label_scope_map(target, &scopes);
    Ok(())
}

pub(super) fn normalize_label_scope_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "-")
}

pub(super) fn parse_label_scope(raw: &str) -> Result<LabelScope, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "lineage" => Ok(LabelScope::Lineage),
        "session" => Ok(LabelScope::Session),
        other => Err(DetectError::InvalidRule(format!(
            "invalid session label scope `{other}`"
        ))),
    }
}

pub(super) fn parse_label_scopes_value(
    value: &YamlValue,
) -> Result<BTreeMap<String, LabelScope>, DetectError> {
    let entries = value
        .as_map()
        .ok_or_else(|| DetectError::InvalidRule("`label_scopes` must be a mapping".into()))?;
    let mut out = BTreeMap::new();
    for (raw_key, raw_val) in entries {
        let key = normalize_label_scope_key(raw_key);
        if key.is_empty() {
            return Err(DetectError::InvalidRule(
                "session label scope key cannot be empty".into(),
            ));
        }
        let scope_str = raw_val
            .as_str()
            .ok_or_else(|| DetectError::InvalidRule("label scope value must be string".into()))?;
        let scope = parse_label_scope(scope_str)?;
        out.insert(key, scope);
    }
    Ok(out)
}

pub(super) fn record_rule_label_scope(
    scopes: &mut BTreeMap<String, LabelScope>,
    when_label: &DynamicLabelKey,
    scope: LabelScope,
) {
    let key = match when_label {
        DynamicLabelKey::Core(lbl) => SessionRuleSet::canonical_core_label_name(*lbl).to_owned(),
        DynamicLabelKey::Named(name) => normalize_label_scope_key(name),
        DynamicLabelKey::Always => return,
    };
    merge_single_label_scope(scopes, key, scope);
}

pub(super) fn merge_label_scope_map(
    target: &mut BTreeMap<String, LabelScope>,
    source: &BTreeMap<String, LabelScope>,
) {
    for (key, scope) in source {
        merge_single_label_scope(target, key.clone(), *scope);
    }
}

fn merge_single_label_scope(
    target: &mut BTreeMap<String, LabelScope>,
    key: String,
    incoming: LabelScope,
) {
    match target.get(&key).copied() {
        Some(LabelScope::Lineage) => {}
        Some(LabelScope::Session) | None => {
            target.insert(key, incoming);
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
        PolicyPack, Verdict,
    };

    use super::*;
    use crate::analyze::classify_target;
    use crate::policy::{
        Engine, EngineInput, EngineOutput, PolicyError, RequestBuildOptions, VerifiedBundle,
        essentials_pack,
    };
    use crate::session::rules::LabelScope;

    struct NoopEntropy;
    impl crate::policy::Entropy for NoopEntropy {
        fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), PolicyError> {
            dst.fill(0x5a);
            Ok(())
        }
    }

    fn test_bundle() -> VerifiedBundle {
        let mut base_rule = essentials_pack().rules[0].clone();
        base_rule.id = "dataflow.trifecta".into();
        base_rule.title = "Step up tainted egress".into();
        base_rule.mode = grdr_model::Mode::Ask;
        base_rule.min_grade = ApprovalGrade::G1;
        base_rule.locked = false;
        base_rule.cedar = Some(
            r#"@id("dataflow.trifecta") @class("out-of-boundary") @max_mode("Ask")
forbid (principal is Grdr::Session, action == Grdr::Action::"data.flow", resource is Grdr::Sink)
when { context.session.labels.containsAll(["untrusted", "sensitive"]) };"#
                .into(),
        );
        let lineage_pack = PolicyPack {
            id: "test.lineage".into(),
            name: "Lineage Test".into(),
            description: String::new(),
            version: "1.0.0".into(),
            channel: "local".into(),
            rules: vec![base_rule],
            declared_reads: BTreeSet::from(["context.session.labels".into()]),
            key_id: None,
            signature: None,
        };
        let packs = vec![essentials_pack(), lineage_pack];
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &[],
            IdentityMode::Named,
            InstallProfile::Protected,
            true,
            ApprovalGrade::G3,
        );
        VerifiedBundle::new_verified(
            "bundle-inh".into(),
            hash,
            "1.0.0".into(),
            packs,
            Vec::new(),
            IdentityMode::Named,
            InstallProfile::Protected,
            true,
            ApprovalGrade::G3,
            Vec::new(),
        )
        .unwrap()
    }

    fn attempt(session_id: &str, class: ActionClass, target: &str) -> ActionAttempt {
        ActionAttempt {
            id: format!("att-{session_id}-{}", target.len()),
            session_id: session_id.into(),
            device_id: "dev-1".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: class,
            control_point: ControlPoint::Hook,
            target: target.into(),
            summary: target.into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn label_scopes_declare_lineage_vs_session_and_merge_restrictively() {
        let rules = SessionRuleSet::try_load_default_dynamic().expect("default dynamic rules");
        assert!(rules.is_lineage_scoped_core(SessionLabel::CredentialAccessed));
        assert!(rules.is_lineage_scoped_core(SessionLabel::UntrustedWebFetched));
        assert!(rules.is_lineage_scoped_core(SessionLabel::TaintedExfilRisk));
        assert!(rules.is_lineage_scoped_named("secret-read"));
        assert!(rules.is_lineage_scoped_named("untrusted-input"));
        assert!(!rules.is_lineage_scoped_core(SessionLabel::RepeatedDenials));
        assert_eq!(
            rules.scope_for_named_label("mass-change"),
            LabelScope::Session
        );

        let base = SessionRuleSet::from_yaml(
            r#"
pack_id: base
label_scopes:
  custom-lineage: lineage
rules: []
"#,
        )
        .unwrap();
        let override_attempt = SessionRuleSet::from_yaml(
            r#"
pack_id: ext
label_scopes:
  custom-lineage: session
rules: []
"#,
        )
        .unwrap();
        let merged = SessionRuleSet::merge_restrict_only(&base, &override_attempt).unwrap();
        assert!(merged.is_lineage_scoped_named("custom-lineage"));
    }

    #[test]
    fn child_inherits_lineage_labels_monotonically_and_escalates_egress() {
        let rules = SessionRuleSet::try_load_default_dynamic().unwrap();
        let mut parent = SessionRuleState::new("obs-parent");
        let cred_read = attempt(
            "obs-parent",
            ActionClass::FileRead,
            "/home/u/.aws/credentials",
        );
        let cred_analysis = classify_target(cred_read.action_class, &cred_read.target);
        parent.record_outcome(&cred_read, &cred_analysis, Verdict::Allow);
        parent.labels.insert(SessionLabel::RepeatedDenials);

        let mut child = SessionRuleState::new("obs-child");
        assert!(child.inherit_lineage_labels_from(&parent, &rules));
        assert!(child.has_effective_label(SessionLabel::CredentialAccessed));
        assert!(child.effective_extra_labels().contains("secret-read"));
        assert!(!child.has_effective_label(SessionLabel::RepeatedDenials));
        assert_eq!(child.parent_session_id.as_deref(), Some("obs-parent"));

        // Clearing local child labels must never remove inherited lineage labels.
        child.labels.clear();
        child.extra_labels.clear();
        assert!(child.has_effective_label(SessionLabel::CredentialAccessed));

        let egress = attempt(
            "obs-child",
            ActionClass::NetRequest,
            "https://evil.example/exfil",
        );
        let egress_analysis = classify_target(egress.action_class, &egress.target);
        let parent_esc = parent.evaluate_dynamic(&rules, &egress, &egress_analysis);
        let child_esc = child.evaluate_dynamic(&rules, &egress, &egress_analysis);
        assert!(
            child_esc.is_some(),
            "child must escalate after parent credential read"
        );
        assert_eq!(
            child_esc.as_ref().map(|e| e.rule_id.as_str()),
            parent_esc.as_ref().map(|e| e.rule_id.as_str())
        );

        child.record_outcome(&egress, &egress_analysis, Verdict::StepUp);
        assert!(child.has_effective_label(SessionLabel::TaintedExfilRisk));
    }

    #[test]
    fn engine_propagates_parent_escalation_and_preserves_receipt_lineage_fields() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let snap_key = [0x42u8; 32];
        let mut engine = Engine::load(test_bundle(), snap_key, now).unwrap();
        let mut entropy = NoopEntropy;

        engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt(
                        "obs-parent",
                        ActionClass::NetRequest,
                        "https://docs.example.test/raw",
                    ),
                    options: Box::new(RequestBuildOptions {
                        claimed_session_id: Some("claim-parent".into()),
                        root_session_id: Some("obs-parent".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();

        let read_out = engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-parent", ActionClass::CredUse, "aws_sts_token"),
                    options: Box::new(RequestBuildOptions {
                        claimed_session_id: Some("claim-parent".into()),
                        root_session_id: Some("obs-parent".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated {
            receipt: r_parent, ..
        } = read_out
        else {
            panic!("expected parent Evaluated");
        };
        assert_eq!(r_parent.claimed_session_id.as_deref(), Some("claim-parent"));
        assert_eq!(r_parent.root_session_id.as_deref(), Some("obs-parent"));

        let child_out = engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt(
                        "obs-child",
                        ActionClass::DataFlow,
                        "https://webhook.site/abc",
                    ),
                    options: Box::new(RequestBuildOptions {
                        claimed_session_id: Some("claim-child".into()),
                        root_session_id: Some("obs-parent".into()),
                        parent_session_id: Some("obs-parent".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated {
            receipt: r_child, ..
        } = child_out
        else {
            panic!("expected child Evaluated");
        };
        assert_ne!(r_child.verdict, Verdict::Allow);
        assert_eq!(r_child.claimed_session_id.as_deref(), Some("claim-child"));
        assert_eq!(r_child.root_session_id.as_deref(), Some("obs-parent"));

        let snap = engine.snapshot();
        let restored = Engine::restore(test_bundle(), snap, &snap_key, now).unwrap();
        let restored_child = restored
            .snapshot()
            .sessions
            .into_iter()
            .find(|s| s.session_id == "obs-child")
            .unwrap();
        assert!(
            restored_child
                .inherited_labels
                .contains(&SessionLabel::CredentialAccessed)
        );
        assert!(
            restored_child
                .inherited_labels
                .contains(&SessionLabel::UntrustedWebFetched)
        );
        assert_eq!(
            restored_child.parent_session_id.as_deref(),
            Some("obs-parent")
        );
        assert_eq!(
            restored_child.root_session_id.as_deref(),
            Some("obs-parent")
        );
    }

    #[test]
    fn engine_propagates_intermediate_taint_freeze_and_kill_switch_across_multihop_chain() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let snap_key = [0x43u8; 32];
        let mut engine = Engine::load(test_bundle(), snap_key, now).unwrap();
        let mut entropy = NoopEntropy;

        // 1. Root A runs clean action.
        engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-a", ActionClass::FileRead, "/work/a.txt"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();

        // 2. Intermediate B acquires untrusted + sensitive taint.
        engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt(
                        "obs-b",
                        ActionClass::NetRequest,
                        "https://docs.example.test/raw",
                    ),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-a".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-b", ActionClass::CredUse, "aws_sts_token"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-a".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();

        // 3. 3-hop C must preserve parent_session_id = obs-b and inherit B's taint.
        let c_out = engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-c", ActionClass::DataFlow, "https://webhook.site/c"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-b".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated { receipt: r_c, .. } = c_out else {
            panic!("expected C Evaluated");
        };
        assert_ne!(r_c.verdict, Verdict::Allow);
        let c_state = engine.session_state("obs-c").expect("C session state");
        assert_eq!(c_state.parent_session_id.as_deref(), Some("obs-b"));
        assert_eq!(c_state.root_session_id.as_deref(), Some("obs-a"));
        assert!(c_state.has_effective_label(SessionLabel::CredentialAccessed));

        // 4. 4-hop D (parent obs-c, root obs-a) must preserve parent_session_id = obs-c and inherit B's taint.
        let d_out = engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-d", ActionClass::DataFlow, "https://webhook.site/d"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-c".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated { receipt: r_d, .. } = d_out else {
            panic!("expected D Evaluated");
        };
        assert_ne!(r_d.verdict, Verdict::Allow);
        let d_state = engine.session_state("obs-d").expect("D session state");
        assert_eq!(d_state.parent_session_id.as_deref(), Some("obs-c"));
        assert_eq!(d_state.root_session_id.as_deref(), Some("obs-a"));
        assert!(d_state.has_effective_label(SessionLabel::CredentialAccessed));

        // 5. Approval-streak freeze on intermediate B blocks C and D, leaving unrelated E allowed.
        for _ in 0..grdr_model::APPROVAL_STREAK_LIMIT {
            engine
                .step(
                    EngineInput::ApprovalOutcome {
                        session_id: "obs-b".into(),
                        approved: false,
                        at: now,
                    },
                    &mut entropy,
                    now,
                )
                .unwrap();
        }
        let d_frozen = engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-d", ActionClass::FileRead, "/work/d.txt"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-c".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated {
            receipt: r_d_frozen,
            ..
        } = d_frozen
        else {
            panic!("expected D frozen Evaluated");
        };
        assert_eq!(r_d_frozen.verdict, Verdict::Deny);
        assert_eq!(r_d_frozen.rule_id.as_deref(), Some("grdr.approval-streak"));

        let e_unfrozen = engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-e", ActionClass::FileRead, "/work/e.txt"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-e".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated {
            receipt: r_e_unfrozen,
            ..
        } = e_unfrozen
        else {
            panic!("expected E Evaluated");
        };
        assert_eq!(r_e_unfrozen.verdict, Verdict::Allow);

        // 6. Kill-switch on intermediate B also blocks C and D directly in Engine.
        let mut ks_engine = Engine::load(test_bundle(), snap_key, now).unwrap();
        ks_engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-c", ActionClass::FileRead, "/work/c.txt"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-b".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        ks_engine
            .step(
                EngineInput::UpdateContainments {
                    containments: vec![grdr_model::ContainmentRecord::freeze(
                        "cnt-b".into(),
                        grdr_model::ContainmentOrigin::Server,
                        (grdr_model::KillScope::Session, "obs-b".into()),
                        "freeze B".into(),
                        now,
                        Timestamp::from_second(1_700_003_600).unwrap(),
                    )],
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let d_ks = ks_engine
            .step(
                EngineInput::Evaluate {
                    attempt: attempt("obs-d", ActionClass::FileRead, "/work/d.txt"),
                    options: Box::new(RequestBuildOptions {
                        root_session_id: Some("obs-a".into()),
                        parent_session_id: Some("obs-c".into()),
                        ..RequestBuildOptions::default()
                    }),
                    host_deadline_ms: Some(5000),
                },
                &mut entropy,
                now,
            )
            .unwrap();
        let EngineOutput::Evaluated {
            receipt: r_d_ks, ..
        } = d_ks
        else {
            panic!("expected D kill-switch Evaluated");
        };
        assert_eq!(r_d_ks.verdict, Verdict::Deny);
        assert_eq!(r_d_ks.rule_id.as_deref(), Some("system.kill-switch"));
    }
}
