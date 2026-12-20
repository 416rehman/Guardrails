// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parser for `grdr.policy-tests.v1` YAML test-vector documents (`grdr policy test`).

use std::collections::BTreeSet;

use grdr_model::{ActionClass, ApprovalGrade, Verdict};

use super::PolicyError;
use super::pack_vectors::{PackTestVector, VectorSessionFixture};
use super::request::{ActorKind, RequestBuildOptions};

const VECTOR_DEFAULT_AGENT: &str = "pack-test-agent";

#[derive(Default)]
struct VectorBuilder {
    id: String,
    verdict: Option<Verdict>,
    rule: Option<String>,
    action: Option<ActionClass>,
    target: String,
    agent: Option<String>,
    options: RequestBuildOptions,
    fixtures: BTreeSet<VectorSessionFixture>,
}

impl VectorBuilder {
    fn finish(self) -> Result<PackTestVector, PolicyError> {
        let expect_verdict = self.verdict.ok_or_else(|| PolicyError::ValidationFailed {
            rule_id: self.id.clone(),
            detail: "test vector missing `expect_verdict`".into(),
        })?;
        let action = self.action.ok_or_else(|| PolicyError::ValidationFailed {
            rule_id: self.id.clone(),
            detail: "test vector missing `action`".into(),
        })?;
        Ok(PackTestVector {
            id: self.id,
            expect_verdict,
            expect_rule: self.rule,
            action,
            target: self.target,
            agent: self
                .agent
                .unwrap_or_else(|| VECTOR_DEFAULT_AGENT.to_owned()),
            options: self.options,
            fixtures: self.fixtures,
        })
    }
}

/// Parses a `grdr.policy-tests.v1` YAML test-vector document.
pub fn parse_policy_vectors_yaml(raw: &str) -> Result<Vec<PackTestVector>, PolicyError> {
    let mut vectors = Vec::new();
    let mut current: Option<VectorBuilder> = None;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- id:") {
            if let Some(prev) = current.take() {
                vectors.push(prev.finish()?);
            }
            let id = unquote_yaml(rest);
            if id.is_empty() {
                return Err(PolicyError::ValidationFailed {
                    rule_id: "pack.tests".into(),
                    detail: "test vector has empty `id`".into(),
                });
            }
            current = Some(VectorBuilder {
                id,
                ..VectorBuilder::default()
            });
            continue;
        }
        let Some(builder) = current.as_mut() else {
            continue;
        };
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        apply_vector_field(builder, key.trim(), &unquote_yaml(val))?;
    }

    if let Some(last) = current.take() {
        vectors.push(last.finish()?);
    }
    Ok(vectors)
}

fn apply_vector_field(
    builder: &mut VectorBuilder,
    key: &str,
    val: &str,
) -> Result<(), PolicyError> {
    match key {
        "expect_verdict" => {
            builder.verdict = Some(parse_verdict(val, &builder.id)?);
        }
        "expect_rule" => {
            if !val.is_empty() {
                builder.rule = Some(val.to_owned());
            }
        }
        "action" => {
            builder.action = Some(parse_action(val, &builder.id)?);
        }
        "target" => builder.target = val.to_owned(),
        "agent" => {
            if !val.is_empty() {
                builder.agent = Some(val.to_owned());
            }
        }
        "port" => builder.options.parsed_port = val.parse().ok(),
        "server_pinned" => builder.options.mcp_hints.server_pinned = val.parse().ok(),
        "tool_pinned" => builder.options.mcp_hints.tool_pinned = val.parse().ok(),
        "args_extracted" => builder.options.mcp_hints.args_extracted = val == "true",
        "read_only_hint" => builder.options.mcp_hints.read_only_hint = val.parse().ok(),
        "child_depth" => {
            if let Ok(depth) = val.parse() {
                builder.options.child_depth = depth;
            }
        }
        "actor_kind" if val == "undetermined" => {
            builder.options.actor_kind = ActorKind::Undetermined;
        }
        "attribution_grade" => {
            builder.options.attribution_grade = match val {
                "G0" => ApprovalGrade::G0,
                "G1" => ApprovalGrade::G1,
                "G2" => ApprovalGrade::G2,
                "G3" => ApprovalGrade::G3,
                _ => builder.options.attribution_grade,
            };
        }
        "cloud_verified" => builder.options.verification.cloud_verified = val == "true",
        "llm_tenant_verified" => builder.options.verification.llm_tenant_verified = val == "true",
        "taint_cred" if val == "true" => {
            builder
                .fixtures
                .insert(VectorSessionFixture::TaintCredentialRead);
        }
        "taint_web" if val == "true" => {
            builder
                .fixtures
                .insert(VectorSessionFixture::TaintUntrustedWeb);
        }
        "session_frozen" if val == "true" => {
            builder.fixtures.insert(VectorSessionFixture::SessionFrozen);
        }
        _ => {}
    }
    Ok(())
}

fn parse_verdict(raw: &str, vector_id: &str) -> Result<Verdict, PolicyError> {
    match raw {
        "Allow" => Ok(Verdict::Allow),
        "Modify" => Ok(Verdict::Modify),
        "StepUp" => Ok(Verdict::StepUp),
        "Defer" => Ok(Verdict::Defer),
        "Deny" => Ok(Verdict::Deny),
        other => Err(PolicyError::ValidationFailed {
            rule_id: vector_id.to_owned(),
            detail: format!("unknown expected verdict `{other}`"),
        }),
    }
}

fn parse_action(raw: &str, vector_id: &str) -> Result<ActionClass, PolicyError> {
    match raw {
        "exec" => Ok(ActionClass::Exec),
        "file.read" => Ok(ActionClass::FileRead),
        "file.write" => Ok(ActionClass::FileWrite),
        "file.delete" => Ok(ActionClass::FileDelete),
        "net.connect" => Ok(ActionClass::NetConnect),
        "net.request" => Ok(ActionClass::NetRequest),
        "llm.request" => Ok(ActionClass::LlmRequest),
        "mcp.connect" => Ok(ActionClass::McpConnect),
        "mcp.call" => Ok(ActionClass::McpCall),
        "cred.use" => Ok(ActionClass::CredUse),
        "agent.spawn" => Ok(ActionClass::AgentSpawn),
        "config.change" => Ok(ActionClass::ConfigChange),
        "elevate" => Ok(ActionClass::Elevate),
        "ui.act" => Ok(ActionClass::UiAct),
        "data.flow" => Ok(ActionClass::DataFlow),
        other => Err(PolicyError::ValidationFailed {
            rule_id: vector_id.to_owned(),
            detail: format!("unknown action `{other}` in test vector"),
        }),
    }
}

fn unquote_yaml(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner.replace("''", "'");
    }
    trimmed.to_owned()
}
