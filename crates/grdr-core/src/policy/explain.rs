// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Plain-English explanations generated from policy rules.

use cedar_policy::{Effect, Policy};
use grdr_model::{ActionClass, ApprovalGrade, LossBehaviour, Mode, PolicyRule};
use serde::{Deserialize, Serialize};

use super::PolicyError;
use super::lint::extract_policy_actions;
use super::lint_scan::{cedar_body_slice, strip_comments_and_strings};
use super::render::{
    PARSER_DEPTH_LIMIT, parse_optional_mode, parse_rule_annotations, render_rule_cedar,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleExplanation {
    pub rule_id: String,
    pub pack_id: String,
    pub mode: Mode,
    pub max_mode: Mode,
    pub rule_class: String,
    pub min_grade: ApprovalGrade,
    pub approver: String,
    pub on_loss: String,
    pub final_rule: bool,
    pub principal: String,
    pub actions: Vec<String>,
    pub conditions: Vec<String>,
    pub exceptions: Vec<String>,
    pub effect_summary: String,
    pub message: String,
    pub steer: String,
    pub plain_english: String,
}

/// Produces a deterministic, model-free plain-English explanation of `rule`.
pub fn explain_policy_rule(
    pack_id: &str,
    rule: &PolicyRule,
) -> Result<RuleExplanation, PolicyError> {
    let source = match rule.cedar.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw) => raw.to_owned(),
        None => render_rule_cedar(rule),
    };
    let parsed =
        Policy::parse_with_depth_limit(None, &source, PARSER_DEPTH_LIMIT).map_err(|e| {
            PolicyError::CompileFailed {
                rule_id: rule.id.clone(),
                detail: e.to_string(),
            }
        })?;
    let anns = parse_rule_annotations(&rule.id, &parsed)?;
    let max_mode = parse_optional_mode(&rule.id, parsed.annotation("max_mode"), Mode::Block)?;
    let rule_class = parsed
        .annotation("class")
        .unwrap_or("out-of-boundary")
        .to_owned();
    let min_grade = anns.min_grade.unwrap_or(rule.min_grade);
    let final_rule = rule.locked || anns.is_final;
    let on_loss = loss_label(anns.on_loss).to_owned();
    let message = parsed
        .annotation("message")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| rule.reason_template.clone());
    let steer = parsed
        .annotation("steer")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| rule.title.clone());

    let canonical = parsed.to_string();
    let body = cedar_body_slice(&canonical);
    let principal = describe_principal(body);
    let action_list = extract_actions_or_matcher(&source, rule);
    let actions: Vec<String> = action_list
        .iter()
        .map(|ac| describe_action(*ac).to_owned())
        .collect();
    let (when_part, unless_part) = split_when_unless(body);
    let conditions = describe_clauses(when_part);
    let exceptions = describe_clauses(unless_part);
    let effect_summary = describe_effect(
        parsed.effect(),
        rule.mode,
        final_rule,
        min_grade,
        &anns.approver,
    );
    let plain_english = compose_plain_english(
        &principal,
        &actions,
        &conditions,
        &exceptions,
        &effect_summary,
    );

    Ok(RuleExplanation {
        rule_id: rule.id.clone(),
        pack_id: pack_id.to_owned(),
        mode: rule.mode,
        max_mode,
        rule_class,
        min_grade,
        approver: anns.approver,
        on_loss,
        final_rule,
        principal,
        actions,
        conditions,
        exceptions,
        effect_summary,
        message,
        steer,
        plain_english,
    })
}

fn extract_actions_or_matcher(source: &str, rule: &PolicyRule) -> Vec<ActionClass> {
    let from_cedar = extract_policy_actions(source);
    if !from_cedar.is_empty() {
        return from_cedar;
    }
    rule.matcher.action_classes.clone()
}

fn describe_principal(body: &str) -> String {
    let sanitized = strip_comments_and_strings(body, false);
    if sanitized.contains("principal is Grdr::Session") {
        "agent sessions".to_owned()
    } else if sanitized.contains("principal is Grdr::Process") {
        "host processes".to_owned()
    } else {
        "any agent session or host process".to_owned()
    }
}

fn describe_action(action: ActionClass) -> &'static str {
    match action {
        ActionClass::Exec => "running commands",
        ActionClass::FileRead => "reading files",
        ActionClass::FileWrite => "writing files",
        ActionClass::FileDelete => "deleting files",
        ActionClass::NetConnect => "opening network connections",
        ActionClass::NetRequest => "sending network requests",
        ActionClass::LlmRequest => "calling model endpoints",
        ActionClass::McpConnect => "connecting to MCP servers",
        ActionClass::McpCall => "invoking MCP tools",
        ActionClass::CredUse => "using credentials",
        ActionClass::AgentSpawn => "spawning child agents",
        ActionClass::ConfigChange => "changing configuration",
        ActionClass::Elevate => "elevating privileges",
        ActionClass::UiAct => "interacting with desktop UI",
        ActionClass::DataFlow => "sending data to external sinks",
    }
}

fn split_when_unless(body: &str) -> (&str, &str) {
    let after_when = body.split_once("when").map_or("", |(_, rest)| rest);
    if let Some((w, u)) = after_when.split_once("unless") {
        (w, u)
    } else if !after_when.is_empty() {
        (after_when, "")
    } else if let Some((_, u)) = body.split_once("unless") {
        ("", u)
    } else {
        ("", "")
    }
}

fn describe_clauses(section: &str) -> Vec<String> {
    let trimmed = section
        .trim()
        .trim_matches(|c| matches!(c, '{' | '}' | ';'));
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_clause in trimmed.split("&&") {
        let clause = raw_clause
            .trim()
            .trim_matches(|c| matches!(c, '{' | '}' | ';'));
        if clause.is_empty() {
            continue;
        }
        out.push(translate_clause(clause));
    }
    out
}

fn translate_clause(clause: &str) -> String {
    if clause.contains("resource.classes") {
        return format!("target matches class check ({})", compact_expr(clause));
    }
    if clause.contains("context.command.classes") {
        return format!("command matches class check ({})", compact_expr(clause));
    }
    if clause.contains("context.http.classes") {
        return format!(
            "HTTP request matches class check ({})",
            compact_expr(clause)
        );
    }
    if clause.contains("context.facts") {
        return format!("request raises fact ({})", compact_expr(clause));
    }
    if clause.contains("context.session.labels") {
        return format!("session carries label ({})", compact_expr(clause));
    }
    if clause.contains("!resource.in_workspace") {
        return "target path is outside the workspace".to_owned();
    }
    if clause.contains("context.recursive") {
        return "operation is recursive".to_owned();
    }
    if clause.contains("resource.port") {
        return format!("destination port satisfies ({})", compact_expr(clause));
    }
    if clause.contains("context.grants") {
        return "no matching approval grant lifts the rule".to_owned();
    }
    compact_expr(clause)
}

fn compact_expr(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn describe_effect(
    effect: Effect,
    mode: Mode,
    final_rule: bool,
    min_grade: ApprovalGrade,
    approver: &str,
) -> String {
    if effect == Effect::Permit {
        return "permits the action unless forbidden by another rule".to_owned();
    }
    match mode {
        Mode::Off => "is currently Off and does not run".to_owned(),
        Mode::Watch => "logs a Watch finding without stopping the action".to_owned(),
        Mode::Ask => {
            format!("asks for {min_grade:?} approval from `{approver}` before allowing the action")
        }
        Mode::Block if final_rule => {
            "blocks the action immediately with no exception override (final)".to_owned()
        }
        Mode::Block => format!(
            "blocks the action unless an exception from `{approver}` at grade {min_grade:?} is active"
        ),
    }
}

fn compose_plain_english(
    principal: &str,
    actions: &[String],
    conditions: &[String],
    exceptions: &[String],
    effect_summary: &str,
) -> String {
    let action_text = if actions.is_empty() {
        "any action".to_owned()
    } else {
        actions.join(", ")
    };
    let mut sentence = format!("Applies to {principal} when {action_text}");
    if !conditions.is_empty() {
        sentence.push_str(" if ");
        sentence.push_str(&conditions.join(" and "));
    }
    if !exceptions.is_empty() {
        sentence.push_str(", unless ");
        sentence.push_str(&exceptions.join(" and "));
    }
    sentence.push_str(". Currently ");
    sentence.push_str(effect_summary);
    sentence.push('.');
    sentence
}

const fn loss_label(loss: LossBehaviour) -> &'static str {
    match loss {
        LossBehaviour::AllowOnLoss => "allow",
        LossBehaviour::FailClosed => "step-up",
        LossBehaviour::Block => "block",
    }
}
