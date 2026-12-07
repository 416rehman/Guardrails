// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Monotonic lineage-scoped label inheritance and effective label views for `SessionRuleState`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::{ActionClass, ApprovalGrade, SessionLabel, Verdict};

use crate::detect::types::DetectError;
use crate::detect::yaml::{YamlValue, parse_yaml};

use super::SessionRuleState;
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

pub(super) fn parse_escalation_verdict(raw: &str) -> Result<Verdict, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" | "block" => Ok(Verdict::Deny),
        "step-up" | "step_up" => Ok(Verdict::StepUp),
        "defer" => Ok(Verdict::Defer),
        other => Err(DetectError::InvalidRule(format!(
            "invalid session rule verdict `{other}`"
        ))),
    }
}

pub(super) fn parse_grade(raw: &str) -> Result<ApprovalGrade, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "g0" => Ok(ApprovalGrade::G0),
        "g1" => Ok(ApprovalGrade::G1),
        "g2" => Ok(ApprovalGrade::G2),
        "g3" => Ok(ApprovalGrade::G3),
        other => Err(DetectError::InvalidRule(format!(
            "invalid session rule min_grade `{other}`"
        ))),
    }
}

pub(super) fn parse_dynamic_label(raw: &str) -> DynamicLabelKey {
    match raw.trim().to_ascii_lowercase().as_str() {
        "credential-accessed" | "credential_accessed" => {
            DynamicLabelKey::Core(SessionLabel::CredentialAccessed)
        }
        "untrusted-web-fetched" | "untrusted_web_fetched" => {
            DynamicLabelKey::Core(SessionLabel::UntrustedWebFetched)
        }
        "repeated-denials" | "repeated_denials" => {
            DynamicLabelKey::Core(SessionLabel::RepeatedDenials)
        }
        "tainted-exfil-risk" | "tainted_exfil_risk" => {
            DynamicLabelKey::Core(SessionLabel::TaintedExfilRisk)
        }
        other => DynamicLabelKey::Named(other.to_owned()),
    }
}

pub(super) fn parse_action_class(raw: &str) -> Option<ActionClass> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "exec" => Some(ActionClass::Exec),
        "file.read" => Some(ActionClass::FileRead),
        "file.write" => Some(ActionClass::FileWrite),
        "file.delete" => Some(ActionClass::FileDelete),
        "net.connect" => Some(ActionClass::NetConnect),
        "net.request" => Some(ActionClass::NetRequest),
        "llm.request" => Some(ActionClass::LlmRequest),
        "mcp.connect" => Some(ActionClass::McpConnect),
        "mcp.call" => Some(ActionClass::McpCall),
        "cred.use" => Some(ActionClass::CredUse),
        "agent.spawn" => Some(ActionClass::AgentSpawn),
        "config.change" => Some(ActionClass::ConfigChange),
        "elevate" => Some(ActionClass::Elevate),
        "ui.act" => Some(ActionClass::UiAct),
        "data.flow" => Some(ActionClass::DataFlow),
        _ => None,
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
                    attempt: attempt("obs-parent", ActionClass::FileRead, "~/.ssh/id_ed25519"),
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
}
