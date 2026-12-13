// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_core::policy::{
    CompileOptions, ContextField, CryptoEntropy, Engine, EngineInput, EngineOutput,
    RequestBuildOptions, VerifiedBundle, compile_packs_with_options,
};
use grdr_crypto::{fill_random, sha256_hex};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, AssuranceLevel, AssuranceRecord, ControlPoint,
    ControlStrength, DecisionReceipt, IdentityMode, InstallProfile, KillSwitchState, OnFailure,
    PolicyPack, SignatureStatus, TamperGrade, TrustedKeyInfo, Verdict, Visibility, verify_pack,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

use crate::IntegrationError;
pub use crate::vpa_auth::{CopilotEnvPolicy, VpaReplayAndEnvTracker};
use crate::vpa_auth::{
    pseudonymise_actor, verify_copilot_bearer_jwt, verify_standard_webhooks_hmac,
};

const MAX_ANTHROPIC_REASON_CHARS: usize = 500;
const VPA_SESSION_ID: &str = "vpa-stateless";
const VPA_DEVICE_ID: &str = "vpa-callout";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpaEvalResult {
    pub verdict: Verdict,
    pub would_deny_in_shadow: bool,
    pub rule_id: Option<String>,
    pub exception_route: String,
    pub assurance: AssuranceRecord,
    pub capped_assurance_level: AssuranceLevel,
    pub stateless_only_enforced: bool,
    pub pseudonymised_actor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnthropicHookRequest {
    pub instance_id: String,
    pub webhook_id: String,
    pub webhook_timestamp_secs: i64,
    pub webhook_signature: String,
    pub actor_email: Option<String>,
    pub tool_name: Option<String>,
    pub target_or_prompt: String,
    pub is_prompt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopilotStudioRequest {
    pub instance_id: String,
    pub environment_id: String,
    pub bearer_jwt: String,
    pub user_id: Option<String>,
    pub tool_definition_name: String,
    pub input_values: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalloutDecision {
    Deny,
    StepUp,
    Abstain,
}

pub trait VerdictProviderAdapter {
    fn provider_name(&self) -> &'static str;
    fn vendor_fail_mode(&self) -> OnFailure;
    fn shadow_mode(&self) -> bool;
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_stateless_only(
    packs: &[PolicyPack],
    trusted_keys: &[TrustedKeyInfo],
    attempt: &ActionAttempt,
    vendor_on_failure: OnFailure,
    shadow_mode: bool,
    pseudonymised_actor: Option<String>,
    now: Timestamp,
) -> Result<VpaEvalResult, IntegrationError> {
    if trusted_keys.is_empty() {
        return Err(IntegrationError::InvalidManifest(
            "VPA evaluation requires at least one trusted pack key".to_owned(),
        ));
    }
    for pack in packs {
        if verify_pack(pack, trusted_keys) != SignatureStatus::Verified {
            return Err(IntegrationError::InvalidManifest(format!(
                "VPA pack `{}` failed signature verification",
                pack.id
            )));
        }
    }
    let compiled = compile_packs_with_options(
        packs,
        &KillSwitchState::Inactive,
        VPA_SESSION_ID,
        VPA_DEVICE_ID,
        &CompileOptions::default(),
        now,
    )
    .map_err(|e| IntegrationError::InvalidManifest(format!("VPA pack compile: {e}")))?;
    if let Some(stateful) = compiled.active_rules.iter().find(|m| !m.stateless) {
        return Err(IntegrationError::InvalidManifest(format!(
            "VPA rule `{}` reads session state and cannot be evaluated statelessly",
            stateful.rule_id
        )));
    }
    let stateless_packs = packs.to_vec();
    let bundle_keys = trusted_keys.to_vec();

    let bundle_hash = VerifiedBundle::compute_bundle_hash(
        &stateless_packs,
        &[],
        IdentityMode::Named,
        InstallProfile::Protected,
        false,
        ApprovalGrade::G2,
    );
    let verified = VerifiedBundle::new_verified(
        "vpa-stateless".to_owned(),
        bundle_hash,
        "1.0.0".to_owned(),
        stateless_packs,
        Vec::new(),
        IdentityMode::Named,
        InstallProfile::Protected,
        false,
        ApprovalGrade::G2,
        bundle_keys,
    )
    .map_err(|e| IntegrationError::InvalidManifest(format!("VPA bundle init: {e}")))?;

    let mut snapshot_key = [0_u8; 32];
    fill_random(&mut snapshot_key).map_err(|e| {
        IntegrationError::OutboxState(format!("VPA ephemeral snapshot entropy failed: {e}"))
    })?;
    let engine_res = Engine::load(verified, snapshot_key, now);
    snapshot_key.zeroize();
    let mut engine = engine_res
        .map_err(|e| IntegrationError::InvalidManifest(format!("VPA engine load: {e}")))?;

    let mut options = RequestBuildOptions::default();
    options.extra_absent.insert(ContextField::SessionLabels);
    let mut entropy = CryptoEntropy;

    let output = engine
        .step(
            EngineInput::Evaluate {
                attempt: attempt.clone(),
                options: Box::new(options),
                host_deadline_ms: Some(150),
            },
            &mut entropy,
            now,
        )
        .map_err(|e| IntegrationError::MalformedPayload(format!("VPA decide failed: {e}")))?;

    let receipt = match output {
        EngineOutput::Evaluated { receipt, .. } => *receipt,
        _ => {
            return Err(IntegrationError::MalformedPayload(
                "unexpected VPA engine output".to_owned(),
            ));
        }
    };

    Ok(build_vpa_eval_result(
        &receipt,
        vendor_on_failure,
        shadow_mode,
        pseudonymised_actor,
    ))
}

/// Checks the Standard Webhooks signature and replay window for an Anthropic inference hook call
/// without parsing the body or recording the webhook id, so handlers authenticate before parsing.
pub fn verify_anthropic_hook_signature(
    webhook_id: &str,
    webhook_timestamp_secs: i64,
    webhook_signature: &str,
    raw_body: &str,
    hmac_secret: &[u8],
    now_secs: i64,
) -> Result<(), IntegrationError> {
    verify_standard_webhooks_hmac(
        webhook_id,
        webhook_timestamp_secs,
        webhook_signature,
        raw_body,
        hmac_secret,
        now_secs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_anthropic_inference_hook(
    req: &AnthropicHookRequest,
    raw_body: &str,
    hmac_secret: &[u8],
    pseudonym_key: &[u8],
    packs: &[PolicyPack],
    trusted_keys: &[TrustedKeyInfo],
    shadow_mode: bool,
    vendor_on_failure: OnFailure,
    tracker: &VpaReplayAndEnvTracker,
    now: Timestamp,
) -> Result<Value, IntegrationError> {
    let now_secs = now.as_second();
    verify_standard_webhooks_hmac(
        &req.webhook_id,
        req.webhook_timestamp_secs,
        &req.webhook_signature,
        raw_body,
        hmac_secret,
        now_secs,
    )?;
    tracker.record_webhook_id(&req.webhook_id, now_secs)?;

    let pseudo = req
        .actor_email
        .as_deref()
        .map(|email| pseudonymise_actor(pseudonym_key, "vpa.actor.email", email))
        .transpose()?;

    let action_class = if req.is_prompt {
        ActionClass::LlmRequest
    } else {
        map_claude_tool_to_action_class(req.tool_name.as_deref().unwrap_or("bash"))
    };

    let attempt = ActionAttempt {
        id: format!("vpa-anth-{}", req.webhook_id),
        session_id: "stateless-vpa".to_owned(),
        device_id: req.instance_id.clone(),
        device_name: "anthropic-inference-hook".to_owned(),
        agent_name: "Claude Enterprise".to_owned(),
        action_class,
        control_point: ControlPoint::Connector,
        target: req.target_or_prompt.clone(),
        summary: "stateless inference hook check".to_owned(),
        timestamp: now,
        user_id: pseudo.clone(),
        user_display: None,
        turn_index: 0,
        span_id: None,
        parent_span_id: None,
        span_kind: Default::default(),
        duration_ms: 0,
        provenance: Default::default(),
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        ..Default::default()
    };

    let eval = evaluate_stateless_only(
        packs,
        trusted_keys,
        &attempt,
        vendor_on_failure,
        shadow_mode,
        pseudo,
        now,
    )?;

    if eval.verdict == Verdict::Allow {
        Ok(json!({ "action": "allow" }))
    } else {
        let rule = eval.rule_id.as_deref().unwrap_or("policy.block");
        let raw_reason = format!("Rule {rule} denied action; route: {}", eval.exception_route);
        let deny_reason: String = raw_reason
            .chars()
            .take(MAX_ANTHROPIC_REASON_CHARS)
            .collect();
        Ok(json!({
            "action": "deny",
            "deny_reason": deny_reason,
        }))
    }
}

pub fn handle_copilot_studio_webhook(
    req: &CopilotStudioRequest,
    policy: &CopilotEnvPolicy,
    packs: &[PolicyPack],
    now: Timestamp,
) -> Result<Value, IntegrationError> {
    let now_secs = now.as_second();
    verify_copilot_bearer_jwt(&req.bearer_jwt, policy, now_secs)?;

    let pseudo = req
        .user_id
        .as_deref()
        .map(|u| pseudonymise_actor(&policy.pseudonym_key, "vpa.copilot.user", u))
        .transpose()?;

    let attempt = ActionAttempt {
        id: format!(
            "vpa-copilot-{}",
            sha256_hex(req.tool_definition_name.as_bytes())
        ),
        session_id: "stateless-vpa".to_owned(),
        device_id: req.environment_id.clone(),
        device_name: "copilot-studio".to_owned(),
        agent_name: "Microsoft Copilot Studio".to_owned(),
        action_class: ActionClass::McpCall,
        control_point: ControlPoint::Connector,
        target: format!("{}: {}", req.tool_definition_name, req.input_values),
        summary: "copilot tool execution evaluation".to_owned(),
        timestamp: now,
        user_id: pseudo.clone(),
        user_display: None,
        turn_index: 0,
        span_id: None,
        parent_span_id: None,
        span_kind: Default::default(),
        duration_ms: 0,
        provenance: Default::default(),
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        ..Default::default()
    };

    let eval = evaluate_stateless_only(
        packs,
        &policy.trusted_pack_keys,
        &attempt,
        policy.vendor_on_failure,
        policy.shadow_mode,
        pseudo,
        now,
    )?;

    let block_action = eval.verdict != Verdict::Allow;
    Ok(json!({
        "blockAction": block_action,
        "reasonCode": eval.rule_id.unwrap_or_else(|| "allow".to_owned()),
        "reason": if block_action { "Blocked by Guardrails stateless policy" } else { "Allowed" },
        "diagnostics": {
            "control": "request",
            "assurance": "AL1",
            "statelessOnly": true,
            "exceptionRoute": eval.exception_route,
        }
    }))
}

/// Checks a Copilot Studio bearer token against the instance's policy without recording its id,
/// for the endpoint check the vendor makes before it sends real calls.
pub fn verify_copilot_bearer(
    raw_token: &str,
    policy: &CopilotEnvPolicy,
    now_secs: i64,
) -> Result<(), IntegrationError> {
    verify_copilot_bearer_jwt(raw_token, policy, now_secs)
}

pub fn apply_restrict_only_callout(
    local_verdict: Verdict,
    callout: CalloutDecision,
    has_content_or_redacted_grant: bool,
) -> Result<Verdict, IntegrationError> {
    if !has_content_or_redacted_grant {
        return Err(IntegrationError::ForbiddenScope(
            "call-out provider requires content or redacted_arguments grant".to_owned(),
        ));
    }
    if local_verdict == Verdict::Deny {
        return Ok(Verdict::Deny);
    }
    match callout {
        CalloutDecision::Deny => Ok(Verdict::Deny),
        CalloutDecision::StepUp => {
            if local_verdict == Verdict::Allow || local_verdict == Verdict::Modify {
                Ok(Verdict::StepUp)
            } else {
                Ok(local_verdict)
            }
        }
        CalloutDecision::Abstain => Ok(local_verdict),
    }
}

fn build_vpa_eval_result(
    receipt: &DecisionReceipt,
    vendor_on_failure: OnFailure,
    shadow_mode: bool,
    pseudonymised_actor: Option<String>,
) -> VpaEvalResult {
    let raw_deny = matches!(
        receipt.verdict,
        Verdict::Deny | Verdict::StepUp | Verdict::Modify | Verdict::Defer
    );
    let final_verdict = if shadow_mode {
        Verdict::Allow
    } else if raw_deny {
        Verdict::Deny
    } else {
        Verdict::Allow
    };

    VpaEvalResult {
        verdict: final_verdict,
        would_deny_in_shadow: shadow_mode && raw_deny,
        rule_id: receipt.rule_id.clone(),
        exception_route: "/approvals/request".to_owned(),
        assurance: AssuranceRecord {
            visibility: Visibility::Observed,
            control: ControlStrength::Request,
            on_failure: vendor_on_failure,
            tamper: TamperGrade::User,
        },
        capped_assurance_level: AssuranceLevel::Al1Observed,
        stateless_only_enforced: true,
        pseudonymised_actor,
    }
}

fn map_claude_tool_to_action_class(tool_name: &str) -> ActionClass {
    match tool_name.to_ascii_lowercase().as_str() {
        "bash" | "shell" | "exec" => ActionClass::Exec,
        "read" | "glob" | "grep" => ActionClass::FileRead,
        "write" | "edit" | "multiedit" => ActionClass::FileWrite,
        "webfetch" | "websearch" => ActionClass::NetRequest,
        _ => ActionClass::McpCall,
    }
}
