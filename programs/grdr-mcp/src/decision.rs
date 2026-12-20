// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Daemon + D-14 signed CompiledFloorTable decision resolution driving `grdr-broker::McpBroker`.

use std::future::Future;
use std::pin::Pin;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_broker::{BrokerOutcome, McpBroker};
use grdr_core::analyze::effects::attach_tool_effects;
use grdr_core::compile::evaluate_compiled_floor;
use grdr_core::policy::{ReceiptDigestInput, compute_receipt_digest};
use grdr_mcp_proto::{
    McpAttemptContext, McpMethod, McpRequest, ToolDescriptor, mcp_call_to_attempt,
};
use grdr_model::eval::ObligationKind;
use grdr_model::{
    ActionAttempt, ActionClass, CodedError, CompiledFloorTable, ControlPoint, DecisionReceipt,
    Grant, MCP_APPROVAL_RULE_IDS, McpAttemptFacts, McpTransport, Mode, PolicyPack,
    ProvenanceSource, SignatureStatus, TrustedKeyInfo, Verdict, verify_floor_table,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_ports::DecisionEnginePort;

use crate::McpBrokerError;
use crate::egress_controls::McpRuntimeControls;
pub use crate::ipc_client::IpcDaemonDecisionSource;
use crate::pinning::{PinApprovalState, PinRegistry};

pub const DEFAULT_DECIDE_TIMEOUT_MS: u64 = 1_500;

pub type DecideFuture<'a> =
    Pin<Box<dyn Future<Output = Result<DecisionReceipt, McpBrokerError>> + Send + 'a>>;

pub trait AsyncDecisionSource: Send + Sync {
    fn evaluate_attempt<'a>(&'a self, attempt: &'a ActionAttempt) -> DecideFuture<'a>;
}

#[derive(Debug, Clone)]
pub struct MediationResult {
    pub outcome: BrokerOutcome,
    pub pin_state: PinApprovalState,
    pub manifest_pinned: bool,
    pub degraded: bool,
}

/// What the broker holds besides the request: how the server is reached, the signed floor for
/// degraded mode, and the runtime egress controls.
#[derive(Clone, Copy)]
pub struct MediationEnv<'a> {
    pub transport: McpTransport,
    pub floor: Option<(&'a CompiledFloorTable, &'a [TrustedKeyInfo])>,
    pub controls: Option<&'a McpRuntimeControls>,
}

struct PreResolvedEngine {
    receipt: DecisionReceipt,
}

impl DecisionEnginePort for PreResolvedEngine {
    fn load_packs(&mut self, _packs: Vec<PolicyPack>) -> Result<(), CodedError> {
        Ok(())
    }

    fn add_grant(&mut self, _grant: Grant) -> Result<(), CodedError> {
        Ok(())
    }

    fn evaluate(&mut self, _attempt: &ActionAttempt) -> Result<DecisionReceipt, CodedError> {
        Ok(self.receipt.clone())
    }
}

/// Evaluates an MCP request through pin verification, shadowing check, poisoning check,
/// async daemon decision (or verified D-14 signed floor fallback), and `grdr_broker::McpBroker`,
/// with runtime egress controls (honeytokens, clipboard-write `ui.act`, production targets, and
/// CoW `snapshot` obligation enforcement). The attempt carries the server's identity and approval.
pub async fn mediate_mcp_request_with_controls<S: AsyncDecisionSource>(
    source: &S,
    pins: &PinRegistry,
    req: &McpRequest,
    desc: Option<&ToolDescriptor>,
    ctx: &McpAttemptContext,
    env: MediationEnv<'_>,
) -> Result<MediationResult, McpBrokerError> {
    let MediationEnv {
        transport,
        floor,
        controls,
    } = env;
    let manifest_pinned = pins.is_manifest_pinned(&ctx.server_name);
    let pin_state = if req.method == McpMethod::ToolsCall {
        let tool = req.tool_name.as_deref().unwrap_or("");
        pins.verify_tool_call(&ctx.server_name, tool, desc)?
    } else {
        PinApprovalState::UnpinnedFirstSight
    };

    let mut attempt =
        mcp_call_to_attempt(req, ctx).map_err(|e| McpBrokerError::Transport(e.to_string()))?;
    if let (McpMethod::ToolsCall, Some(tool)) = (&req.method, req.tool_name.as_deref()) {
        attach_tool_effects(
            &mut attempt,
            tool,
            &req.arguments,
            desc.map(|d| &d.input_schema),
        )
        .map_err(|e| McpBrokerError::FailClosed(e.to_string()))?;
    }
    attempt_facts(
        pins,
        ctx,
        transport,
        pin_state == PinApprovalState::ApprovedMatched,
    )
    .stamp(&mut attempt);

    let arg_text = format!(
        "{} {} {}",
        req.tool_name.as_deref().unwrap_or(""),
        req.target_hint.as_deref().unwrap_or(""),
        req.arguments
    );
    if let Some(ctrl) = controls {
        let decoy_hit = ctrl
            .check_honeytokens(&arg_text)
            .or_else(|| ctrl.check_honeytokens_in_target(req.target_hint.as_deref().unwrap_or("")))
            .or_else(|| ctrl.check_honeytokens_in_value(&req.arguments));
        if let Some(decoy_id) = decoy_hit {
            let receipt = synthetic_floor_receipt(
                &attempt,
                Verdict::Deny,
                Some("cred.honeytoken.matched"),
                &format!("decoy honeytoken `{decoy_id}` matched in MCP request"),
            );
            let mut broker = McpBroker::new(PreResolvedEngine { receipt });
            let outcome = broker
                .mediate_call(req, desc, ctx)
                .map_err(|e| McpBrokerError::Transport(e.to_string()))?;
            return Ok(MediationResult {
                outcome,
                pin_state,
                manifest_pinned,
                degraded: false,
            });
        }
        if let Some(ui_sig) = ctrl.detect_clipboard_write(&arg_text) {
            let ui_attempt = ActionAttempt {
                id: format!("att_{}", Uuid::now_v7().simple()),
                session_id: ctx.session_id.clone(),
                device_id: ctx.device_id.clone(),
                device_name: "local-host".into(),
                agent_name: ctx.agent_name.clone(),
                action_class: ActionClass::UiAct,
                control_point: ControlPoint::McpBroker,
                target: ui_sig.target,
                summary: format!("ui.act {} mcp_server={}", ui_sig.rule_id, ctx.server_name),
                timestamp: ctx.timestamp,
                provenance: ProvenanceSource::Mediated,
                ..Default::default()
            };
            let (ui_receipt, ui_degraded) =
                resolve_with_floor_fallback(source, &ui_attempt, floor).await?;
            if ui_receipt.verdict != Verdict::Allow {
                let mut broker = McpBroker::new(PreResolvedEngine {
                    receipt: ui_receipt,
                });
                let outcome = broker
                    .mediate_call(req, desc, ctx)
                    .map_err(|e| McpBrokerError::Transport(e.to_string()))?;
                return Ok(MediationResult {
                    outcome,
                    pin_state,
                    manifest_pinned,
                    degraded: ui_degraded,
                });
            }
        }
        let target_probe = req.target_hint.as_deref().unwrap_or(&attempt.target);
        if ctrl.is_production_target(target_probe)
            || json_has_production_target(&req.arguments, ctrl, 0)
        {
            attempt.action_class = ActionClass::DataFlow;
            attempt.summary = format!("production-target {}", attempt.summary);
        }
    }

    let (mut receipt, degraded) = resolve_with_floor_fallback(source, &attempt, floor).await?;

    let req_needs_snapshot = req
        .arguments
        .get("requires_snapshot")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let receipt_needs_snapshot = receipt.rule_id.as_deref() == Some("obligation.snapshot")
        || receipt.reason.contains("obligation:snapshot");
    if let Some(ctrl) = controls
        && receipt.verdict == Verdict::Allow
        && (req_needs_snapshot || receipt_needs_snapshot)
        && let Err((rule_code, detail)) =
            ctrl.enforce_cow_snapshot_obligation(&[ObligationKind::Snapshot], receipt.verdict)
    {
        receipt.verdict = Verdict::Deny;
        receipt.rule_id = Some(rule_code.to_owned());
        receipt.reason = detail;
    }

    let mut broker = McpBroker::new(PreResolvedEngine { receipt });
    let outcome = broker
        .mediate_call(req, desc, ctx)
        .map_err(|e| McpBrokerError::Transport(e.to_string()))?;

    Ok(MediationResult {
        outcome,
        pin_state,
        manifest_pinned,
        degraded,
    })
}

async fn resolve_with_floor_fallback<S: AsyncDecisionSource>(
    source: &S,
    attempt: &ActionAttempt,
    floor: Option<(&CompiledFloorTable, &[TrustedKeyInfo])>,
) -> Result<(DecisionReceipt, bool), McpBrokerError> {
    match source.evaluate_attempt(attempt).await {
        Ok(receipt) => return Ok((receipt, false)),
        Err(err @ McpBrokerError::FailClosed(_)) => return Err(err),
        Err(McpBrokerError::FloorUntrusted) => return Err(McpBrokerError::FloorUntrusted),
        Err(_) => {}
    }

    tracing::warn!(
        sr = "SR-15",
        degraded = true,
        session_id = %attempt.session_id,
        action_class = attempt.action_class.as_str(),
        "grdr-daemon unavailable; evaluating MCP request under D-14 degraded floor mode"
    );

    let Some((table, trusted_keys)) = floor else {
        return Ok((
            synthetic_floor_receipt(
                attempt,
                Verdict::Deny,
                Some("mcp.daemon-unavailable"),
                "daemon unreachable and no signed floor table provided; failing closed",
            ),
            true,
        ));
    };

    if verify_floor_table(table, trusted_keys) != SignatureStatus::Verified {
        return Err(McpBrokerError::FloorUntrusted);
    }

    if let Some(matched) = evaluate_compiled_floor(
        table,
        attempt.action_class,
        &attempt.agent_name,
        &attempt.target,
    ) {
        return Ok((
            synthetic_floor_receipt(
                attempt,
                matched.verdict,
                Some(&matched.rule_id),
                "evaluated against signed offline compiled floor",
            ),
            true,
        ));
    }

    Ok((
        synthetic_floor_receipt(
            attempt,
            Verdict::Deny,
            Some("mcp.degraded-fail-closed"),
            "D-14 degraded offline floor denies unmatched MCP request while daemon is unreachable",
        ),
        true,
    ))
}

fn attempt_facts(
    pins: &PinRegistry,
    ctx: &McpAttemptContext,
    transport: McpTransport,
    tool_approved: bool,
) -> McpAttemptFacts {
    McpAttemptFacts {
        server_id: ctx.server_name.clone(),
        transport,
        server_approved: pins.is_manifest_pinned(&ctx.server_name),
        tool_approved,
    }
}

/// Whether policy denies a call to `tool` on a server whose tools are not approved, by one of the
/// approval rules. The broker hides such tools from `tools/list`. An unreachable daemon answers
/// `false`: the listing stays complete and every call is still decided on its own.
pub async fn denies_unapproved_tool<S: AsyncDecisionSource>(
    source: &S,
    pins: &PinRegistry,
    ctx: &McpAttemptContext,
    transport: McpTransport,
    tool: &str,
) -> bool {
    let probe = McpRequest {
        id: None,
        method: McpMethod::ToolsCall,
        tool_name: Some(tool.to_owned()),
        arguments: serde_json::Value::Null,
        target_hint: None,
    };
    let Ok(mut attempt) = mcp_call_to_attempt(&probe, ctx) else {
        return false;
    };
    attempt_facts(pins, ctx, transport, false).stamp(&mut attempt);
    match source.evaluate_attempt(&attempt).await {
        Ok(receipt) => {
            receipt.verdict == Verdict::Deny
                && receipt
                    .rule_id
                    .as_deref()
                    .is_some_and(|rule| MCP_APPROVAL_RULE_IDS.contains(&rule))
        }
        Err(err) => {
            tracing::warn!(error = %err, "approval check for tools/list skipped; calls stay mediated");
            false
        }
    }
}

#[must_use]
pub fn build_mcp_receipt(
    attempt: &ActionAttempt,
    verdict: Verdict,
    rule_id: Option<&str>,
    reason: &str,
    next_step: &str,
    receipt_id_override: Option<&str>,
    now: Timestamp,
) -> DecisionReceipt {
    let receipt_id = receipt_id_override
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("rcp_{}", Uuid::now_v7().simple()), str::to_owned);
    let digest = compute_receipt_digest(&ReceiptDigestInput {
        attempt_id: &attempt.id,
        session_id: &attempt.session_id,
        agent_name: &attempt.agent_name,
        action_class: attempt.action_class,
        target: &attempt.target,
        verdict,
        rule_id,
        decided_at: now,
    });
    DecisionReceipt {
        receipt_id,
        attempt_id: attempt.id.clone(),
        session_id: attempt.session_id.clone(),
        device_id: attempt.device_id.clone(),
        agent_name: attempt.agent_name.clone(),
        action_class: attempt.action_class,
        control_point: attempt.control_point,
        target: attempt.target.clone(),
        verdict,
        would_be: None,
        rule_id: rule_id.map(str::to_owned),
        pack_id: Some("grdr-mcp".into()),
        mode_applied: Some(Mode::Block),
        grant_id: None,
        reason: reason.to_owned(),
        next_step: next_step.to_owned(),
        receipt_digest: digest,
        decided_at: now,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

fn json_has_production_target(
    val: &serde_json::Value,
    ctrl: &McpRuntimeControls,
    depth: usize,
) -> bool {
    if depth >= 64 {
        return false;
    }
    match val {
        serde_json::Value::String(s) => ctrl.is_production_target(s),
        serde_json::Value::Array(arr) => arr
            .iter()
            .any(|el| json_has_production_target(el, ctrl, depth.saturating_add(1))),
        serde_json::Value::Object(map) => map
            .values()
            .any(|v| json_has_production_target(v, ctrl, depth.saturating_add(1))),
        _ => false,
    }
}

#[must_use]
pub fn synthetic_floor_receipt(
    attempt: &ActionAttempt,
    verdict: Verdict,
    rule_id: Option<&str>,
    reason: &str,
) -> DecisionReceipt {
    let now = SystemClock::new().now_wall().unwrap_or(attempt.timestamp);
    build_mcp_receipt(
        attempt,
        verdict,
        rule_id,
        reason,
        "inspect MCP policy decision receipt",
        None,
        now,
    )
}
