// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Golden vector for the `Skill` entity's `risk_rules` set: a policy reads which artifact
//! inspection rules matched with `contains`, instead of one boolean per rule.

use std::collections::BTreeSet;
use std::str::FromStr;

use cedar_policy::{Authorizer, Decision, PolicySet, ValidationMode, Validator};
use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use jiff::Timestamp;

use crate::policy::compiler::runtime_schema;
use crate::policy::{RequestBuildOptions, SkillRequestMeta, build_cedar_request_with_options};

const SKILL_ID: &str = "deploy-helper";
const POLICY_HAS_SCRIPTS: &str = r#"permit(principal, action, resource) when {
    Grdr::Skill::"deploy-helper".risk_rules.contains("has-scripts")
};"#;

fn decide(policy_src: &str, risk_rules: &[&str]) -> Decision {
    let attempt = ActionAttempt {
        id: "att-skill-rules".into(),
        session_id: "sess-skill-rules".into(),
        device_id: "dev-1".into(),
        device_name: "host-1".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "ls".into(),
        summary: "ls".into(),
        timestamp: Timestamp::UNIX_EPOCH,
        ..Default::default()
    };
    let opts = RequestBuildOptions {
        skill_meta: Some(SkillRequestMeta {
            id: SKILL_ID.into(),
            kind: "skill".into(),
            digest_pinned: false,
            risk_rules: risk_rules.iter().map(|r| (*r).to_owned()).collect(),
            classes: BTreeSet::new(),
        }),
        ..Default::default()
    };
    let built = build_cedar_request_with_options(
        &attempt,
        &[],
        &[],
        &[],
        None,
        &opts,
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    let policies = PolicySet::from_str(policy_src).unwrap();
    let schema = runtime_schema().unwrap();
    let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
    assert!(
        validation.validation_passed(),
        "policy must type-check against the schema: {validation:?}"
    );
    Authorizer::new()
        .is_authorized(&built.request, &policies, &built.entities)
        .decision()
}

#[test]
fn a_policy_reads_matched_inspection_rules_as_a_set() {
    assert_eq!(
        decide(POLICY_HAS_SCRIPTS, &["has-scripts", "bidi-obfuscation"]),
        Decision::Allow
    );
}

#[test]
fn a_rule_the_pack_did_not_match_does_not_satisfy_contains() {
    assert_eq!(
        decide(POLICY_HAS_SCRIPTS, &["bidi-obfuscation"]),
        Decision::Deny
    );
    assert_eq!(decide(POLICY_HAS_SCRIPTS, &[]), Decision::Deny);
}

#[test]
fn a_rule_id_added_to_the_pack_needs_no_schema_change() {
    let policy = r#"permit(principal, action, resource) when {
        Grdr::Skill::"deploy-helper".risk_rules.contains("conceal-artefact")
    };"#;
    assert_eq!(decide(policy, &["conceal-artefact"]), Decision::Allow);
}
