// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Vendor payload normalizers and response formatters for cloud gateway adapters
//! (`/v1/guard`, AuthZEN v1.0, LiteLLM, agentgateway, Agent Router, Kong).

use grdr_llm_proto::egress_controls::{extract_file_targets_from_json, is_synthetic_or_url_target};
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, parse_strict_json_bytes};
use grdr_model::{ActionClass, Verdict};
use grdr_strings::sanitize_untrusted_text;
use serde_json::{Map, Value, json};

use crate::ProxyError;
use crate::gateway_manifest::{
    GatewayAdapterManifest, GatewayCallerBinding, GatewayOnFailure, MAX_GATEWAY_BODY_BYTES,
    check_template_injection_and_master_key,
};

const MAX_GATEWAY_STRINGS: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedGatewayRequest {
    pub adapter_id: String,
    pub session_id: String,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub target: String,
    pub snapshot_targets: Result<Vec<String>, &'static str>,
    pub inspect_texts: Vec<String>,
    pub command_hint: Option<String>,
    pub a2a_method: Option<String>,
    pub requires_cow_snapshot: bool,
    pub on_failure: GatewayOnFailure,
}

pub fn normalize_gateway_payload(
    adapter_id: &str,
    body: &[u8],
    manifest: &GatewayAdapterManifest,
    caller: &GatewayCallerBinding,
    deployment_on_failure: Option<GatewayOnFailure>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let val = parse_strict_json_bytes(body, MAX_GATEWAY_BODY_BYTES, MAX_JSON_DEPTH)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid gateway JSON payload: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(ProxyError::Sr39Rejected(
            "gateway JSON root must be an object".into(),
        ));
    };

    let spec = manifest.adapters.iter().find(|a| a.id == adapter_id);
    let default_fail = spec.map_or(GatewayOnFailure::Closed, |s| s.default_on_failure);
    let configured_fail = deployment_on_failure.unwrap_or(default_fail);
    if let Some(req_fail_raw) = obj.get("on_failure").and_then(Value::as_str)
        && req_fail_raw.eq_ignore_ascii_case("open")
        && configured_fail != GatewayOnFailure::Open
    {
        return Err(ProxyError::PolicyDenied(
            "GRDR-PROXY-0003: untrusted request cannot escalate adapter on_failure=open".into(),
        ));
    }
    let effective_fail = if obj
        .get("on_failure")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
    {
        GatewayOnFailure::Closed
    } else {
        configured_fail
    };

    let mut texts = Vec::new();
    collect_json_strings(&val, 0, &mut texts)?;
    check_template_injection_and_master_key(&texts, manifest)?;

    let mut req = match adapter_id {
        "authzen_evaluation_v1" => normalize_authzen(obj, effective_fail, texts),
        "litellm_generic_guardrail" => normalize_litellm(obj, effective_fail, texts),
        "agentgateway_ext_mcp" => normalize_agentgateway(obj, effective_fail, texts),
        "agent_router_ext_proc" => normalize_agent_router(obj, effective_fail, texts),
        "kong_ai_proxy" => normalize_kong(obj, effective_fail, texts),
        _ => normalize_guard_v1(obj, effective_fail, texts),
    }?;

    if let Some(bound_sid) = &caller.bound_session_id {
        if !req.session_id.is_empty() && req.session_id != *bound_sid {
            return Err(ProxyError::PolicyDenied(
                "GRDR-PROXY-0003: caller token session mismatch".into(),
            ));
        }
        req.session_id = bound_sid.clone();
        req.agent_name = caller.agent_name.clone();
    } else if req.session_id.trim().is_empty() {
        return Err(ProxyError::Sr39Rejected(
            "shared-secret gateway call requires non-empty session_id".into(),
        ));
    }

    Ok(req)
}

#[must_use]
pub fn format_adapter_response(
    adapter_id: &str,
    verdict: Verdict,
    on_failure: GatewayOnFailure,
    failed_open: bool,
    reason: &str,
    receipt_id: &str,
) -> Value {
    let allow = verdict == Verdict::Allow;
    let clean_reason = sanitize_untrusted_text(reason);
    match adapter_id {
        "authzen_evaluation_v1" => json!({
            "decision": allow,
            "context": {
                "verdict": format!("{verdict:?}"),
                "receipt_id": receipt_id,
                "reason": clean_reason,
                "on_failure": on_failure,
            }
        }),
        "litellm_generic_guardrail" => {
            let action = match verdict {
                Verdict::Allow => "NONE",
                Verdict::Modify => "GUARDRAIL_INTERVENED",
                _ => "BLOCKED",
            };
            json!({
                "action": action,
                "blocked_reason": if allow { Value::Null } else { Value::String(clean_reason) },
                "on_failure": on_failure,
                "failed_open": failed_open,
                "receipt_id": receipt_id,
            })
        }
        _ => json!({
            "adapter": adapter_id,
            "decision": allow,
            "verdict": format!("{verdict:?}"),
            "receipt_id": receipt_id,
            "reason": clean_reason,
            "on_failure": on_failure,
        }),
    }
}

fn explicit_snapshot_targets(
    obj: &Map<String, Value>,
    direct_target: Option<&str>,
) -> Result<Vec<String>, &'static str> {
    let mut targets = extract_file_targets_from_json(&Value::Object(obj.clone()))?;
    if let Some(raw) = direct_target {
        let trimmed = raw.trim();
        if !is_synthetic_or_url_target(trimmed) && !targets.iter().any(|t| t == trimmed) {
            targets.push(trimmed.to_owned());
        }
    }
    Ok(targets)
}

fn normalize_guard_v1(
    obj: &Map<String, Value>,
    on_failure: GatewayOnFailure,
    texts: Vec<String>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let session_id = pick_str(obj, &["session_id"]).unwrap_or_default();
    let agent_name = pick_str(obj, &["agent_name"]).unwrap_or_else(|| "gateway-agent".into());
    let explicit_target = pick_str(obj, &["target"]);
    let target = explicit_target
        .clone()
        .or_else(|| pick_str(obj, &["url", "resource"]))
        .unwrap_or_else(|| "gateway".into());
    let snapshot_targets = explicit_snapshot_targets(obj, explicit_target.as_deref());
    let action_class = parse_action_class(pick_str(obj, &["action_class", "action"]).as_deref());
    let command_hint = pick_str(obj, &["command", "shell_command"]);
    let a2a_method = pick_str(obj, &["a2a_method"]);
    let requires_cow_snapshot = obj
        .get("requires_snapshot")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(NormalizedGatewayRequest {
        adapter_id: "grdr_guard_v1".into(),
        session_id,
        agent_name,
        action_class,
        target,
        snapshot_targets,
        inspect_texts: texts,
        command_hint,
        a2a_method,
        requires_cow_snapshot,
        on_failure,
    })
}

fn normalize_authzen(
    obj: &Map<String, Value>,
    on_failure: GatewayOnFailure,
    texts: Vec<String>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let subject = obj
        .get("subject")
        .and_then(Value::as_object)
        .ok_or_else(|| ProxyError::Sr39Rejected("AuthZEN missing `subject` object".into()))?;
    let resource = obj
        .get("resource")
        .and_then(Value::as_object)
        .ok_or_else(|| ProxyError::Sr39Rejected("AuthZEN missing `resource` object".into()))?;
    let action = obj
        .get("action")
        .and_then(Value::as_object)
        .ok_or_else(|| ProxyError::Sr39Rejected("AuthZEN missing `action` object".into()))?;
    let ctx = obj.get("context").and_then(Value::as_object);
    let action_name = action.get("name").and_then(Value::as_str).unwrap_or("");
    let session_id = ctx
        .and_then(|c| c.get("session_id").and_then(Value::as_str))
        .or_else(|| subject.get("id").and_then(Value::as_str))
        .unwrap_or("")
        .to_owned();
    let agent_name = subject
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("authzen-subject")
        .to_owned();
    let explicit_resource = resource.get("id").and_then(Value::as_str);
    let target = explicit_resource.unwrap_or("authzen-resource").to_owned();
    let snapshot_targets = ctx.map_or_else(
        || Ok(Vec::new()),
        |c| explicit_snapshot_targets(c, explicit_resource),
    );
    let a2a_method = ctx
        .and_then(|c| c.get("a2a_method").and_then(Value::as_str))
        .or_else(|| {
            if action_name.eq_ignore_ascii_case("SendMessage")
                || action_name.eq_ignore_ascii_case("message/send")
            {
                Some(action_name)
            } else {
                None
            }
        })
        .map(str::to_owned);
    let command_hint = ctx
        .and_then(|c| c.get("command").and_then(Value::as_str))
        .map(str::to_owned);
    Ok(NormalizedGatewayRequest {
        adapter_id: "authzen_evaluation_v1".into(),
        session_id,
        agent_name,
        action_class: parse_action_class(Some(action_name)),
        target,
        snapshot_targets,
        inspect_texts: texts,
        command_hint,
        a2a_method,
        requires_cow_snapshot: ctx
            .and_then(|c| c.get("requires_snapshot").and_then(Value::as_bool))
            .unwrap_or(false),
        on_failure,
    })
}

fn normalize_litellm(
    obj: &Map<String, Value>,
    on_failure: GatewayOnFailure,
    texts: Vec<String>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let session_id =
        pick_str(obj, &["session_id", "user_id", "litellm_call_id"]).unwrap_or_default();
    let model = pick_str(obj, &["model"]).unwrap_or_else(|| "litellm-model".into());
    let target =
        pick_str(obj, &["target", "api_base"]).unwrap_or_else(|| format!("litellm://{model}"));
    Ok(NormalizedGatewayRequest {
        adapter_id: "litellm_generic_guardrail".into(),
        session_id,
        agent_name: "litellm-proxy".into(),
        action_class: ActionClass::LlmRequest,
        target,
        snapshot_targets: Ok(Vec::new()),
        inspect_texts: texts,
        command_hint: pick_str(obj, &["command"]),
        a2a_method: None,
        requires_cow_snapshot: false,
        on_failure,
    })
}

fn normalize_agentgateway(
    obj: &Map<String, Value>,
    on_failure: GatewayOnFailure,
    texts: Vec<String>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let session_id = pick_str(obj, &["session_id"]).unwrap_or_default();
    let is_mcp = obj.get("mcp").is_some();
    let tool = obj
        .get("mcp")
        .and_then(|m| m.get("params"))
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(|n| format!("mcp://{n}"));
    let explicit_target = pick_str(obj, &["target"]);
    let snapshot_targets = obj
        .get("mcp")
        .and_then(|m| m.get("params"))
        .and_then(|p| p.get("arguments"))
        .and_then(Value::as_object)
        .map_or_else(
            || {
                Ok(explicit_target
                    .iter()
                    .map(|t| t.trim())
                    .filter(|t| !is_synthetic_or_url_target(t))
                    .map(str::to_owned)
                    .collect())
            },
            |args| explicit_snapshot_targets(args, explicit_target.as_deref()),
        );
    Ok(NormalizedGatewayRequest {
        adapter_id: "agentgateway_ext_mcp".into(),
        session_id,
        agent_name: "agentgateway".into(),
        action_class: if is_mcp {
            ActionClass::McpCall
        } else {
            ActionClass::LlmRequest
        },
        target: tool.unwrap_or_else(|| explicit_target.unwrap_or_else(|| "agentgateway".into())),
        snapshot_targets,
        inspect_texts: texts,
        command_hint: pick_str(obj, &["command"]),
        a2a_method: pick_str(obj, &["a2a_method"]),
        requires_cow_snapshot: obj
            .get("requires_snapshot")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        on_failure,
    })
}

fn normalize_agent_router(
    obj: &Map<String, Value>,
    on_failure: GatewayOnFailure,
    texts: Vec<String>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let path = obj
        .get("attributes")
        .and_then(|a| a.get("request"))
        .and_then(|r| r.get("http"))
        .and_then(|h| h.get("path"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| pick_str(obj, &["path", "target"]))
        .unwrap_or_else(|| "/".into());
    Ok(NormalizedGatewayRequest {
        adapter_id: "agent_router_ext_proc".into(),
        session_id: pick_str(obj, &["session_id"]).unwrap_or_default(),
        agent_name: "agent-router".into(),
        action_class: parse_action_class(pick_str(obj, &["action"]).as_deref()),
        target: path,
        snapshot_targets: Ok(Vec::new()),
        inspect_texts: texts,
        command_hint: pick_str(obj, &["command"]),
        a2a_method: pick_str(obj, &["a2a_method"]),
        requires_cow_snapshot: false,
        on_failure,
    })
}

fn normalize_kong(
    obj: &Map<String, Value>,
    on_failure: GatewayOnFailure,
    texts: Vec<String>,
) -> Result<NormalizedGatewayRequest, ProxyError> {
    let host = obj
        .get("service")
        .and_then(|s| s.get("host"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| pick_str(obj, &["host", "target"]))
        .unwrap_or_else(|| "kong-upstream".into());
    Ok(NormalizedGatewayRequest {
        adapter_id: "kong_ai_proxy".into(),
        session_id: pick_str(obj, &["session_id"]).unwrap_or_default(),
        agent_name: "kong-ai-proxy".into(),
        action_class: ActionClass::LlmRequest,
        target: host,
        snapshot_targets: Ok(Vec::new()),
        inspect_texts: texts,
        command_hint: pick_str(obj, &["command"]),
        a2a_method: pick_str(obj, &["a2a_method"]),
        requires_cow_snapshot: false,
        on_failure,
    })
}

fn pick_str(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_action_class(raw: Option<&str>) -> ActionClass {
    let lower = raw.unwrap_or("").trim().to_ascii_lowercase();
    match lower.as_str() {
        "mcp_call" | "tools/call" | "mcp" => ActionClass::McpCall,
        "agent_spawn" | "message/send" | "sendmessage" | "a2a" => ActionClass::AgentSpawn,
        "data_flow" | "egress" | "export" => ActionClass::DataFlow,
        "ui_act" | "clipboard" | "clipboard_write" => ActionClass::UiAct,
        "file_write" | "write" => ActionClass::FileWrite,
        _ => ActionClass::LlmRequest,
    }
}

fn collect_json_strings(
    val: &Value,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), ProxyError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProxyError::Sr39Rejected(format!(
            "gateway JSON nesting depth {depth} exceeds {MAX_JSON_DEPTH}"
        )));
    }
    match val {
        Value::String(s) => {
            if out.len() >= MAX_GATEWAY_STRINGS {
                return Err(ProxyError::Sr39Rejected(format!(
                    "gateway payload exceeds {MAX_GATEWAY_STRINGS} inspected strings"
                )));
            }
            out.push(s.clone());
        }
        Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, depth.saturating_add(1), out)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= MAX_GATEWAY_STRINGS {
                    return Err(ProxyError::Sr39Rejected(format!(
                        "gateway payload exceeds {MAX_GATEWAY_STRINGS} inspected strings"
                    )));
                }
                out.push(k.clone());
                collect_json_strings(v, depth.saturating_add(1), out)?;
            }
        }
        _ => {}
    }
    Ok(())
}
