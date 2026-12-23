// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_llm_proto::egress_controls::{extract_file_targets_from_json, is_synthetic_or_url_target};
use grdr_llm_proto::strict_json::parse_strict_json_bytes;
use grdr_model::ActionClass;
use serde_json::{Map, Value};

use crate::error::GatewayError;
use crate::manifest::{
    GatewayAdapterManifest, GatewayOnFailure, check_template_injection_and_master_key,
};

/// What a host allows one gateway payload to carry. Each host reads these from its own limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayBounds {
    pub max_body_bytes: usize,
    pub max_inspected_strings: usize,
    pub max_json_depth: usize,
}

/// Who is calling, as the host proved it before the payload was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayCaller<'a> {
    /// A credential minted for one session: the payload cannot name another session.
    Session {
        session_id: &'a str,
        agent_name: &'a str,
    },
    /// A deployment-wide credential: the session comes from the payload, or from the host's
    /// fallback when the payload names none.
    Service {
        fallback_session_id: Option<&'a str>,
    },
}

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

type Normalizer = fn(
    &Map<String, Value>,
    GatewayOnFailure,
    Vec<String>,
) -> Result<NormalizedGatewayRequest, GatewayError>;

pub fn normalize_gateway_payload(
    adapter_id: &str,
    body: &[u8],
    manifest: &GatewayAdapterManifest,
    caller: GatewayCaller<'_>,
    deployment_on_failure: Option<GatewayOnFailure>,
    bounds: &GatewayBounds,
) -> Result<NormalizedGatewayRequest, GatewayError> {
    let val = parse_strict_json_bytes(body, bounds.max_body_bytes, bounds.max_json_depth)
        .map_err(|e| GatewayError::Rejected(format!("invalid gateway JSON payload: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(GatewayError::Rejected(
            "gateway JSON root must be an object".into(),
        ));
    };

    let default_fail = manifest
        .adapter(adapter_id)
        .map_or(GatewayOnFailure::Closed, |s| s.default_on_failure);
    let configured_fail = deployment_on_failure.unwrap_or(default_fail);
    let requested_fail = obj.get("on_failure").and_then(Value::as_str);
    if requested_fail.is_some_and(|raw| raw.eq_ignore_ascii_case("open"))
        && configured_fail != GatewayOnFailure::Open
    {
        return Err(GatewayError::PolicyDenied(
            "untrusted request cannot escalate adapter on_failure=open".into(),
        ));
    }
    let effective_fail = if requested_fail.is_some_and(|raw| raw.eq_ignore_ascii_case("closed")) {
        GatewayOnFailure::Closed
    } else {
        configured_fail
    };

    let mut texts = Vec::new();
    collect_json_strings(&val, 0, bounds, &mut texts)?;
    check_template_injection_and_master_key(&texts, manifest)?;

    let normalize = normalizer_for(adapter_id)?;
    let mut req = normalize(obj, effective_fail, texts)?;
    bind_session(&mut req, caller)?;
    Ok(req)
}

fn normalizer_for(adapter_id: &str) -> Result<Normalizer, GatewayError> {
    match adapter_id {
        "grdr_guard_v1" => Ok(normalize_guard_v1),
        "authzen_evaluation_v1" => Ok(normalize_authzen),
        "litellm_generic_guardrail" => Ok(normalize_litellm),
        "agentgateway_ext_mcp" => Ok(normalize_agentgateway),
        "agent_router_ext_proc" => Ok(normalize_agent_router),
        "kong_ai_proxy" => Ok(normalize_kong),
        other => Err(GatewayError::Rejected(format!(
            "no normalizer for gateway adapter `{}`",
            grdr_strings::sanitize_untrusted_text(other)
        ))),
    }
}

fn bind_session(
    req: &mut NormalizedGatewayRequest,
    caller: GatewayCaller<'_>,
) -> Result<(), GatewayError> {
    match caller {
        GatewayCaller::Session {
            session_id,
            agent_name,
        } => {
            if !req.session_id.is_empty() && req.session_id != session_id {
                return Err(GatewayError::PolicyDenied(
                    "caller token session mismatch".into(),
                ));
            }
            session_id.clone_into(&mut req.session_id);
            agent_name.clone_into(&mut req.agent_name);
        }
        GatewayCaller::Service {
            fallback_session_id,
        } => {
            if req.session_id.trim().is_empty() {
                let fallback = fallback_session_id.filter(|s| !s.trim().is_empty());
                let Some(fallback) = fallback else {
                    return Err(GatewayError::Rejected(
                        "service gateway call requires a non-empty session_id".into(),
                    ));
                };
                fallback.clone_into(&mut req.session_id);
            }
        }
    }
    Ok(())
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
) -> Result<NormalizedGatewayRequest, GatewayError> {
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
) -> Result<NormalizedGatewayRequest, GatewayError> {
    let subject = obj
        .get("subject")
        .and_then(Value::as_object)
        .ok_or_else(|| GatewayError::Rejected("AuthZEN missing `subject` object".into()))?;
    let resource = obj
        .get("resource")
        .and_then(Value::as_object)
        .ok_or_else(|| GatewayError::Rejected("AuthZEN missing `resource` object".into()))?;
    let action = obj
        .get("action")
        .and_then(Value::as_object)
        .ok_or_else(|| GatewayError::Rejected("AuthZEN missing `action` object".into()))?;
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
) -> Result<NormalizedGatewayRequest, GatewayError> {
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
) -> Result<NormalizedGatewayRequest, GatewayError> {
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
) -> Result<NormalizedGatewayRequest, GatewayError> {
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
) -> Result<NormalizedGatewayRequest, GatewayError> {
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
    bounds: &GatewayBounds,
    out: &mut Vec<String>,
) -> Result<(), GatewayError> {
    if depth > bounds.max_json_depth {
        return Err(GatewayError::Rejected(format!(
            "gateway JSON nesting depth {depth} exceeds {}",
            bounds.max_json_depth
        )));
    }
    let too_many = || {
        GatewayError::Rejected(format!(
            "gateway payload exceeds {} inspected strings",
            bounds.max_inspected_strings
        ))
    };
    match val {
        Value::String(s) => {
            if out.len() >= bounds.max_inspected_strings {
                return Err(too_many());
            }
            out.push(s.clone());
        }
        Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, depth.saturating_add(1), bounds, out)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= bounds.max_inspected_strings {
                    return Err(too_many());
                }
                out.push(k.clone());
                collect_json_strings(v, depth.saturating_add(1), bounds, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}
