// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Scalar YAML field parsers and fail-closed fallback ruleset for `session/rules.rs`.

use std::collections::BTreeMap;

use grdr_model::{ActionClass, ApprovalGrade, SessionLabel, Verdict};

use super::rules::{DynamicLabelKey, SessionRuleSet, SessionRuleSpec};
use crate::detect::types::DetectError;

const FALLBACK_FAIL_CLOSED_RULE_ID: &str = "session.fail-closed-parse-error";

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

pub(super) fn fail_closed_fallback_ruleset() -> SessionRuleSet {
    SessionRuleSet {
        pack_id: "grdr.fail-closed".into(),
        rules: vec![SessionRuleSpec {
            id: FALLBACK_FAIL_CLOSED_RULE_ID.into(),
            when_label: DynamicLabelKey::Always,
            label_scope: None,
            action_classes: vec![
                ActionClass::Exec,
                ActionClass::FileWrite,
                ActionClass::FileDelete,
                ActionClass::NetRequest,
                ActionClass::NetConnect,
                ActionClass::DataFlow,
                ActionClass::LlmRequest,
                ActionClass::McpCall,
                ActionClass::CredUse,
                ActionClass::ConfigChange,
                ActionClass::Elevate,
            ],
            min_risk_score: None,
            count_threshold: None,
            window_secs: None,
            verdict: Verdict::Deny,
            min_grade: ApprovalGrade::G3,
            reason: "Session rules failed validation; failing closed on sensitive actions.".into(),
            next_step: "Inspect embedded session-rules pack integrity.".into(),
        }],
        label_scopes: BTreeMap::new(),
    }
}
