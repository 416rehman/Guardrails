// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_core::policy::validate_declared_read_path;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::proto_conv::{proto_to_action_class, proto_to_approval_grade, proto_to_mode};
use grdr_model::{ActionClass, ApprovalGrade, Mode, PolicyPack, PolicyRule, RuleMatch};
use grdr_proto::common::{
    ActionClass as ProtoActionClass, ApprovalGrade as ProtoApprovalGrade, Mode as ProtoMode,
};
use grdr_proto::wire_lookup::parse_enum;
use grdr_schema::limits::ServerRestLimits;
use serde_json::{Map, Value};

use crate::connect_error::ApiError;

use super::super::gitops::types::{CreatePolicyChangeRequest, PolicyChangeOp, ProposerKind};

/// Size bounds of a proposed change; read from `[server.rest]` in `contracts/limits.toml`.
#[derive(Debug, Clone, Copy)]
pub(super) struct ProposalBounds {
    operations: usize,
    packs: usize,
    rules: usize,
    matcher_items: usize,
}

impl ProposalBounds {
    pub(super) fn from_limits(rest: &ServerRestLimits) -> Self {
        Self {
            operations: rest.mcp_policy_ops_max,
            packs: rest.mcp_replace_packs_max,
            rules: rest.mcp_pack_rules_max,
            matcher_items: rest.mcp_matcher_items_max,
        }
    }
}

pub(super) fn parse_policy_change_request(
    args: &Value,
    bounds: ProposalBounds,
) -> Result<CreatePolicyChangeRequest, ApiError> {
    let obj = expect_obj(args, "propose_policy_change arguments")?;
    let title = req_str(obj, "title", None)?;
    let description = opt_str(obj, "description", None)?.unwrap_or_default();
    let source_ref = opt_str(obj, "sourceRef", Some("source_ref"))?.unwrap_or_default();
    let proposer_kind = match opt_str(obj, "proposerKind", Some("proposer_kind"))? {
        Some(raw) => Some(parse_proposer_kind(&raw)?),
        None => None,
    };
    let ops_arr = req_array(obj, "operations", bounds.operations)?;
    let mut operations = Vec::with_capacity(ops_arr.len());
    for item in ops_arr {
        operations.push(parse_policy_change_op(item, bounds)?);
    }
    Ok(CreatePolicyChangeRequest {
        title,
        description,
        proposer_kind,
        source_ref,
        operations,
    })
}

fn parse_policy_change_op(val: &Value, bounds: ProposalBounds) -> Result<PolicyChangeOp, ApiError> {
    let obj = expect_obj(val, "operation")?;
    match req_str(obj, "kind", None)?.as_str() {
        "upsert_rule" => {
            let min_grade = match opt_str(obj, "min_grade", None)? {
                Some(raw) => Some(parse_grade(&raw)?),
                None => None,
            };
            Ok(PolicyChangeOp::UpsertRule {
                pack_id: req_str(obj, "pack_id", None)?,
                id: opt_str(obj, "id", None)?,
                title: req_str(obj, "title", None)?,
                description: req_str(obj, "description", None)?,
                mode: parse_mode(&req_str(obj, "mode", None)?)?,
                min_grade,
                matcher: parse_rule_match(req_field(obj, "matcher")?, bounds)?,
                reason_template: req_str(obj, "reason_template", None)?,
                cedar: opt_str(obj, "cedar", None)?,
                enabled: opt_bool(obj, "enabled")?,
            })
        }
        "update_rule_mode" => Ok(PolicyChangeOp::UpdateRuleMode {
            rule_id: req_str(obj, "rule_id", None)?,
            mode: parse_mode(&req_str(obj, "mode", None)?)?,
        }),
        "delete_rule" => Ok(PolicyChangeOp::DeleteRule {
            rule_id: req_str(obj, "rule_id", None)?,
        }),
        "replace_pack_rules" => {
            let packs_arr = req_array(obj, "packs", bounds.packs)?;
            let mut packs = Vec::with_capacity(packs_arr.len());
            for item in packs_arr {
                packs.push(parse_policy_pack(item, bounds)?);
            }
            Ok(PolicyChangeOp::ReplacePackRules {
                pack_id: req_str(obj, "pack_id", None)?,
                packs,
            })
        }
        other => Err(invalid_proposal(format!(
            "unsupported operation kind `{other}`"
        ))),
    }
}

fn parse_policy_pack(val: &Value, bounds: ProposalBounds) -> Result<PolicyPack, ApiError> {
    let obj = expect_obj(val, "pack")?;
    reject_unknown_fields(
        obj,
        &[
            "id",
            "name",
            "description",
            "version",
            "channel",
            "rules",
            "declared_reads",
            "key_id",
            "signature",
        ],
        "pack",
    )?;
    let rules_arr = req_array(obj, "rules", bounds.rules)?;
    let mut rules = Vec::with_capacity(rules_arr.len());
    for item in rules_arr {
        rules.push(parse_policy_rule(item, bounds)?);
    }
    let declared_reads = opt_declared_reads(obj, bounds.matcher_items)?;
    Ok(PolicyPack {
        id: req_str(obj, "id", None)?,
        name: req_str(obj, "name", None)?,
        description: req_str(obj, "description", None)?,
        version: req_str(obj, "version", None)?,
        channel: req_str(obj, "channel", None)?,
        rules,
        declared_reads,
        key_id: opt_str(obj, "key_id", None)?,
        signature: opt_str(obj, "signature", None)?,
    })
}

fn parse_policy_rule(val: &Value, bounds: ProposalBounds) -> Result<PolicyRule, ApiError> {
    let obj = expect_obj(val, "rule")?;
    reject_unknown_fields(
        obj,
        &[
            "id",
            "title",
            "description",
            "mode",
            "min_grade",
            "enabled",
            "locked",
            "matcher",
            "hits",
            "would_ask_hits",
            "would_block_hits",
            "reason_template",
            "cedar",
        ],
        "rule",
    )?;
    Ok(PolicyRule {
        id: req_str(obj, "id", None)?,
        title: req_str(obj, "title", None)?,
        description: req_str(obj, "description", None)?,
        mode: parse_mode(&req_str(obj, "mode", None)?)?,
        min_grade: parse_grade(&req_str(obj, "min_grade", None)?)?,
        enabled: req_bool(obj, "enabled")?,
        locked: req_bool(obj, "locked")?,
        matcher: parse_rule_match(req_field(obj, "matcher")?, bounds)?,
        hits: req_u64(obj, "hits")?,
        would_ask_hits: req_u64(obj, "would_ask_hits")?,
        would_block_hits: req_u64(obj, "would_block_hits")?,
        reason_template: req_str(obj, "reason_template", None)?,
        cedar: opt_str(obj, "cedar", None)?,
    })
}

fn parse_rule_match(val: &Value, bounds: ProposalBounds) -> Result<RuleMatch, ApiError> {
    let obj = expect_obj(val, "matcher")?;
    reject_unknown_fields(
        obj,
        &[
            "action_classes",
            "target_prefixes",
            "target_contains",
            "agents",
        ],
        "matcher",
    )?;
    let classes_raw = req_str_array(obj, "action_classes", bounds.matcher_items)?;
    let mut action_classes = Vec::with_capacity(classes_raw.len());
    for raw in classes_raw {
        action_classes.push(parse_action_class(&raw)?);
    }
    Ok(RuleMatch {
        action_classes,
        target_prefixes: req_str_array(obj, "target_prefixes", bounds.matcher_items)?,
        target_contains: req_str_array(obj, "target_contains", bounds.matcher_items)?,
        agents: req_str_array(obj, "agents", bounds.matcher_items)?,
    })
}

fn parse_proposer_kind(raw: &str) -> Result<ProposerKind, ApiError> {
    match raw {
        "human" => Ok(ProposerKind::Human),
        "gitops" => Ok(ProposerKind::Gitops),
        "terraform" => Ok(ProposerKind::Terraform),
        "agent_session" => Ok(ProposerKind::AgentSession),
        _ => Err(invalid_proposal(format!("invalid proposerKind `{raw}`"))),
    }
}

fn parse_mode(raw: &str) -> Result<Mode, ApiError> {
    parse_enum::<ProtoMode>(raw)
        .filter(|&v| v != ProtoMode::Unspecified)
        .and_then(|v| proto_to_mode(v.into()))
        .ok_or_else(|| invalid_proposal(format!("invalid mode `{raw}`")))
}

fn parse_grade(raw: &str) -> Result<ApprovalGrade, ApiError> {
    parse_enum::<ProtoApprovalGrade>(raw)
        .filter(|&v| v != ProtoApprovalGrade::Unspecified)
        .and_then(|v| proto_to_approval_grade(v.into()))
        .ok_or_else(|| invalid_proposal(format!("invalid min_grade `{raw}`")))
}

fn parse_action_class(raw: &str) -> Result<ActionClass, ApiError> {
    parse_enum::<ProtoActionClass>(raw)
        .filter(|&v| v != ProtoActionClass::Unspecified)
        .and_then(|v| proto_to_action_class(v.into()))
        .ok_or_else(|| invalid_proposal(format!("invalid action_class `{raw}`")))
}

fn expect_obj<'a>(val: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>, ApiError> {
    val.as_object()
        .ok_or_else(|| invalid_proposal(format!("{ctx} must be a JSON object")))
}

fn reject_unknown_fields(
    obj: &Map<String, Value>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), ApiError> {
    let allowed_set: BTreeSet<&str> = allowed.iter().copied().collect();
    for key in obj.keys() {
        if !allowed_set.contains(key.as_str()) {
            return Err(invalid_proposal(format!("unknown field `{key}` in {ctx}")));
        }
    }
    Ok(())
}

fn req_field<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a Value, ApiError> {
    obj.get(key)
        .ok_or_else(|| invalid_proposal(format!("missing required field `{key}`")))
}

fn req_str(obj: &Map<String, Value>, primary: &str, alt: Option<&str>) -> Result<String, ApiError> {
    opt_str(obj, primary, alt)?
        .ok_or_else(|| invalid_proposal(format!("missing required string `{primary}`")))
}

fn opt_str(
    obj: &Map<String, Value>,
    primary: &str,
    alt: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let val = obj
        .get(primary)
        .or_else(|| alt.and_then(|key| obj.get(key)));
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid_proposal(format!("`{primary}` must be a string"))),
    }
}

fn req_bool(obj: &Map<String, Value>, key: &str) -> Result<bool, ApiError> {
    req_field(obj, key)?
        .as_bool()
        .ok_or_else(|| invalid_proposal(format!("`{key}` must be a boolean")))
}

fn opt_bool(obj: &Map<String, Value>, key: &str) -> Result<Option<bool>, ApiError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid_proposal(format!("`{key}` must be a boolean"))),
    }
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, ApiError> {
    req_field(obj, key)?
        .as_u64()
        .ok_or_else(|| invalid_proposal(format!("`{key}` must be an unsigned integer")))
}

fn req_array<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    max: usize,
) -> Result<&'a [Value], ApiError> {
    let arr = req_field(obj, key)?
        .as_array()
        .ok_or_else(|| invalid_proposal(format!("`{key}` must be an array")))?;
    if arr.len() > max {
        return Err(invalid_proposal(format!(
            "`{key}` count {} exceeds maximum {max}",
            arr.len()
        )));
    }
    Ok(arr.as_slice())
}

fn req_str_array(obj: &Map<String, Value>, key: &str, max: usize) -> Result<Vec<String>, ApiError> {
    let arr = req_array(obj, key, max)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| invalid_proposal(format!("`{key}` entries must be strings")))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_declared_reads(obj: &Map<String, Value>, max: usize) -> Result<BTreeSet<String>, ApiError> {
    let Some(val) = obj.get("declared_reads") else {
        return Ok(BTreeSet::new());
    };
    if val.is_null() {
        return Ok(BTreeSet::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| invalid_proposal("`declared_reads` must be an array"))?;
    if arr.len() > max {
        return Err(invalid_proposal(format!(
            "`declared_reads` count {} exceeds maximum {max}",
            arr.len()
        )));
    }
    let mut out = BTreeSet::new();
    for item in arr {
        let path = item
            .as_str()
            .ok_or_else(|| invalid_proposal("`declared_reads` entries must be strings"))?;
        validate_declared_read_path(path).map_err(invalid_proposal)?;
        out.insert(path.to_owned());
    }
    Ok(out)
}

fn invalid_proposal(detail: impl Into<String>) -> ApiError {
    ApiError::invalid_argument(
        CODE_INVALID_INPUT,
        "INVALID_PROPOSAL",
        detail,
        "Provide valid operations.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_core::policy::{CompileOptions, compile_packs_with_options};
    use grdr_model::KillSwitchState;
    use jiff::Timestamp;
    use serde_json::json;

    const CEDAR_READING_CLASSES: &str = r#"forbid(principal, action == Grdr::Action::"file.read", resource) when { resource.classes.contains("secret") };"#;

    fn bounds() -> ProposalBounds {
        ProposalBounds {
            operations: 4,
            packs: 4,
            rules: 8,
            matcher_items: 4,
        }
    }

    fn replace_req(declared_reads: Option<Value>, cedar: Option<&str>) -> Value {
        let mut pack = json!({
            "id": "org-custom",
            "name": "Org Custom",
            "description": "Custom pack",
            "version": "1.0.0",
            "channel": "org",
            "rules": [{
                "id": "rule-secret-read",
                "title": "Secret read",
                "description": "Block secret reads",
                "mode": "block",
                "min_grade": "G1",
                "enabled": true,
                "locked": false,
                "matcher": {
                    "action_classes": ["file.read"],
                    "target_prefixes": [],
                    "target_contains": [],
                    "agents": []
                },
                "hits": 0,
                "would_ask_hits": 0,
                "would_block_hits": 0,
                "reason_template": "blocked",
                "cedar": cedar
            }]
        });
        if let Some(reads) = declared_reads {
            pack.as_object_mut()
                .unwrap()
                .insert("declared_reads".into(), reads);
        }
        json!({
            "title": "Replace pack",
            "operations": [{
                "kind": "replace_pack_rules",
                "pack_id": "org-custom",
                "packs": [pack]
            }]
        })
    }

    #[test]
    fn replace_pack_rules_accepts_and_compiles_valid_declared_reads() {
        let req = parse_policy_change_request(
            &replace_req(
                Some(json!(["resource.classes", "resource.classes"])),
                Some(CEDAR_READING_CLASSES),
            ),
            bounds(),
        )
        .unwrap();
        let PolicyChangeOp::ReplacePackRules { packs, .. } = &req.operations[0] else {
            panic!("expected ReplacePackRules");
        };
        assert_eq!(
            packs[0].declared_reads,
            BTreeSet::from(["resource.classes".to_owned()])
        );
        compile_packs_with_options(
            packs,
            &KillSwitchState::Inactive,
            "sess-1",
            "dev-1",
            &CompileOptions::default(),
            Timestamp::UNIX_EPOCH,
        )
        .expect("declared_reads should satisfy Cedar compiler");
    }

    #[test]
    fn replace_pack_rules_omitted_declared_reads_defaults_empty() {
        let req = parse_policy_change_request(&replace_req(None, None), bounds()).unwrap();
        let PolicyChangeOp::ReplacePackRules { packs, .. } = &req.operations[0] else {
            panic!("expected ReplacePackRules");
        };
        assert!(packs[0].declared_reads.is_empty());
    }

    #[test]
    fn replace_pack_rules_rejects_invalid_declared_reads() {
        let too_long = "a".repeat(129);
        for bad in [
            json!(["*"]),
            json!(["resource.*"]),
            json!(["resource classes"]),
            json!([""]),
            json!(["resource\nclasses"]),
            json!([too_long]),
            json!(["../etc/passwd"]),
            json!(["foo;bar"]),
            json!(["a..b"]),
            json!([".a"]),
            json!(["a."]),
            json!("resource.classes"),
            json!([123]),
            json!(["a", "b", "c", "d", "e"]),
        ] {
            let err = parse_policy_change_request(&replace_req(Some(bad.clone()), None), bounds())
                .expect_err(&format!("expected rejection for {bad}"));
            assert_eq!(err.reason(), "INVALID_PROPOSAL", "{bad}");
            assert!(
                !err.message().contains("[[reads]]"),
                "{bad}: {}",
                err.message()
            );
            assert!(
                !err.message().contains("pack.toml"),
                "{bad}: {}",
                err.message()
            );
        }
    }
}
