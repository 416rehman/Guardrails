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
        "port" => {
            let port: u16 = val.parse().map_err(|_| PolicyError::ValidationFailed {
                rule_id: builder.id.clone(),
                detail: format!("invalid `port` value `{val}`"),
            })?;
            builder.options.parsed_port = Some(i64::from(port));
        }
        "server_pinned" => {
            builder.options.mcp_hints.server_pinned =
                Some(parse_strict_bool(val, "server_pinned", &builder.id)?);
        }
        "tool_pinned" => {
            builder.options.mcp_hints.tool_pinned =
                Some(parse_strict_bool(val, "tool_pinned", &builder.id)?);
        }
        "args_extracted" => {
            builder.options.mcp_hints.args_extracted =
                parse_strict_bool(val, "args_extracted", &builder.id)?;
        }
        "read_only_hint" => {
            builder.options.mcp_hints.read_only_hint =
                Some(parse_strict_bool(val, "read_only_hint", &builder.id)?);
        }
        "child_depth" => {
            builder.options.child_depth =
                val.parse().map_err(|_| PolicyError::ValidationFailed {
                    rule_id: builder.id.clone(),
                    detail: format!("invalid `child_depth` value `{val}`"),
                })?;
        }
        "actor_kind" => match val {
            "undetermined" => builder.options.actor_kind = ActorKind::Undetermined,
            "agent" => {}
            other => {
                return Err(PolicyError::ValidationFailed {
                    rule_id: builder.id.clone(),
                    detail: format!("unknown `actor_kind` `{other}`"),
                });
            }
        },
        "attribution_grade" => {
            builder.options.attribution_grade = match val {
                "G0" => ApprovalGrade::G0,
                "G1" => ApprovalGrade::G1,
                "G2" => ApprovalGrade::G2,
                "G3" => ApprovalGrade::G3,
                other => {
                    return Err(PolicyError::ValidationFailed {
                        rule_id: builder.id.clone(),
                        detail: format!("invalid `attribution_grade` `{other}`"),
                    });
                }
            };
        }
        "cloud_verified" => {
            builder.options.verification.cloud_verified =
                parse_strict_bool(val, "cloud_verified", &builder.id)?;
        }
        "llm_tenant_verified" => {
            builder.options.verification.llm_tenant_verified =
                parse_strict_bool(val, "llm_tenant_verified", &builder.id)?;
        }
        "taint_cred" => {
            if parse_strict_bool(val, "taint_cred", &builder.id)? {
                builder
                    .fixtures
                    .insert(VectorSessionFixture::TaintCredentialRead);
            }
        }
        "taint_web" => {
            if parse_strict_bool(val, "taint_web", &builder.id)? {
                builder
                    .fixtures
                    .insert(VectorSessionFixture::TaintUntrustedWeb);
            }
        }
        "session_frozen" => {
            if parse_strict_bool(val, "session_frozen", &builder.id)? {
                builder.fixtures.insert(VectorSessionFixture::SessionFrozen);
            }
        }
        other => {
            return Err(PolicyError::ValidationFailed {
                rule_id: builder.id.clone(),
                detail: format!("unknown test vector field `{other}`"),
            });
        }
    }
    Ok(())
}

fn parse_strict_bool(raw: &str, field: &str, vector_id: &str) -> Result<bool, PolicyError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(PolicyError::ValidationFailed {
            rule_id: vector_id.to_owned(),
            detail: format!("invalid boolean `{other}` for `{field}`"),
        }),
    }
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

fn strip_inline_yaml_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return raw.get(..idx).unwrap_or(raw).trim_end(),
            _ => {}
        }
    }
    raw
}

fn unquote_yaml(raw: &str) -> String {
    let trimmed = strip_inline_yaml_comment(raw.trim()).trim();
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
