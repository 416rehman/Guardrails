// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use clap::ValueEnum;
use grdr_crypto::sha256_hex;
use grdr_model::{ActionClass, ApprovalGrade, GrantScope, InstallProfile};
use grdr_strings::{BRAND_SHORT_NAME, Locale, sanitize_untrusted_text};
use grdr_ui_model::ApprovalChoice;
use grdr_wire::fill_random_bytes;
use grdr_wire::limits::embedded_limits;
use serde::{Deserialize, Serialize};

use crate::error::ApproveError;

pub const MAX_CALL_PREVIEW_CHARS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredGrade {
    G0Click,
    G1UserPresence,
    G2StepUp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    ApproveAction,
    RequestException,
    ConfirmWidening,
    ConfirmJoinTeam,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    Denied,
    Approved,
    ProposalSubmitted,
    TimeLocked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptInput {
    pub locale: Locale,
    pub kind: ApprovalKind,
    pub install_profile: InstallProfile,
    pub managed_org: Option<String>,
    pub request_id: String,
    pub agent_name: String,
    pub session_id: String,
    pub action_class: String,
    pub rule_id: String,
    pub canonical_call: String,
    pub target_pattern: String,
    pub why: String,
    pub what_is_new: String,
    pub grade: RequiredGrade,
    pub server_url: Option<String>,
    pub deployment_fingerprint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalApprovalPrompt {
    pub kind: ApprovalKind,
    pub install_profile: InstallProfile,
    pub request_id: String,
    pub challenge_nonce: String,
    pub action_digest: String,
    pub heading: String,
    pub who: String,
    pub session_id: String,
    pub action_class: String,
    pub rule_id: String,
    pub what: String,
    pub target_pattern: String,
    pub why: String,
    pub what_is_new: String,
    pub control_chars_stripped: bool,
    pub arm_delay_ms: u64,
    pub required_grade: RequiredGrade,
    pub default_choice: ApprovalChoice,
    pub choices: Vec<ApprovalChoice>,
    pub widening_time_lock_seconds: Option<u64>,
    pub join_server_url: Option<String>,
    pub join_fingerprint: Option<String>,
}

pub fn build_prompt(input: &PromptInput) -> Result<CanonicalApprovalPrompt, ApproveError> {
    let clean_call = sanitize_untrusted_text(&input.canonical_call);
    let control_chars_stripped = clean_call != input.canonical_call;
    let truncated_call: String = clean_call.chars().take(MAX_CALL_PREVIEW_CHARS).collect();

    let (default_arm, irreversible_arm, timelock_secs) = match embedded_limits() {
        Ok(lim) => (
            lim.prompt_arm_default_ms,
            lim.prompt_arm_irreversible_ms,
            lim.user_widening_timelock_s,
        ),
        Err(_) => (1000, 2000, 600),
    };

    let required_grade = match input.kind {
        ApprovalKind::ConfirmJoinTeam => RequiredGrade::G2StepUp,
        ApprovalKind::ConfirmWidening => {
            if input.install_profile == InstallProfile::Protected
                || input.managed_org.is_some()
                || input.grade == RequiredGrade::G2StepUp
            {
                RequiredGrade::G2StepUp
            } else {
                RequiredGrade::G1UserPresence
            }
        }
        ApprovalKind::RequestException => {
            if input.install_profile == InstallProfile::Protected || input.managed_org.is_some() {
                RequiredGrade::G2StepUp
            } else {
                input.grade
            }
        }
        ApprovalKind::ApproveAction => {
            if input.install_profile == InstallProfile::Protected
                && input.grade == RequiredGrade::G0Click
            {
                RequiredGrade::G1UserPresence
            } else {
                input.grade
            }
        }
    };

    let arm_delay_ms = match input.kind {
        ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => irreversible_arm,
        ApprovalKind::ApproveAction | ApprovalKind::RequestException => match required_grade {
            RequiredGrade::G2StepUp => irreversible_arm,
            RequiredGrade::G0Click | RequiredGrade::G1UserPresence => default_arm,
        },
    };

    let heading = match input.kind {
        ApprovalKind::ApproveAction => format!("{BRAND_SHORT_NAME}: approve action"),
        ApprovalKind::RequestException => format!("{BRAND_SHORT_NAME}: request exception"),
        ApprovalKind::ConfirmWidening => format!("{BRAND_SHORT_NAME}: confirm protection widening"),
        ApprovalKind::ConfirmJoinTeam => format!("{BRAND_SHORT_NAME}: confirm joining team"),
    };

    let choices = match input.kind {
        ApprovalKind::ApproveAction => vec![
            ApprovalChoice::Deny,
            ApprovalChoice::AllowOnce,
            ApprovalChoice::AllowSession,
            ApprovalChoice::AllowOneHour,
        ],
        ApprovalKind::RequestException
        | ApprovalKind::ConfirmWidening
        | ApprovalKind::ConfirmJoinTeam => vec![ApprovalChoice::Deny, ApprovalChoice::AllowOnce],
    };

    // D-31: time lock applies strictly to standalone User profile self-policy widening,
    // never to Protected installs or org-managed policies (which require true G2 step-up).
    let widening_time_lock_seconds = if input.kind == ApprovalKind::ConfirmWidening
        && input.install_profile == InstallProfile::User
        && input.managed_org.is_none()
    {
        Some(timelock_secs)
    } else {
        None
    };

    let target_pattern = if input.target_pattern.trim().is_empty() {
        truncated_call.clone()
    } else {
        sanitize_untrusted_text(&input.target_pattern)
    };
    let clean_action = sanitize_untrusted_text(&input.action_class);
    let clean_rule = sanitize_untrusted_text(&input.rule_id);
    let clean_session = sanitize_untrusted_text(&input.session_id);
    let clean_who = sanitize_untrusted_text(&input.agent_name);
    let clean_url = input.server_url.as_deref().map(sanitize_untrusted_text);
    let clean_fp = input
        .deployment_fingerprint
        .as_deref()
        .map(sanitize_untrusted_text);
    let action_digest = compute_action_digest(
        &input.request_id,
        &clean_rule,
        &clean_action,
        &clean_call,
        &target_pattern,
        &clean_session,
        clean_url.as_deref(),
        clean_fp.as_deref(),
    );
    let challenge_nonce = generate_challenge_nonce()?;

    Ok(CanonicalApprovalPrompt {
        kind: input.kind,
        install_profile: input.install_profile,
        request_id: input.request_id.clone(),
        challenge_nonce,
        action_digest,
        heading,
        who: clean_who,
        session_id: clean_session,
        action_class: clean_action,
        rule_id: clean_rule,
        what: truncated_call,
        target_pattern,
        why: sanitize_untrusted_text(&input.why),
        what_is_new: sanitize_untrusted_text(&input.what_is_new),
        control_chars_stripped,
        arm_delay_ms,
        required_grade,
        default_choice: ApprovalChoice::Deny,
        choices,
        widening_time_lock_seconds,
        join_server_url: clean_url,
        join_fingerprint: clean_fp,
    })
}

#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_action_digest(
    request_id: &str,
    rule_id: &str,
    action_class: &str,
    canonical_call: &str,
    target_pattern: &str,
    session_id: &str,
    server_url: Option<&str>,
    deployment_fingerprint: Option<&str>,
) -> String {
    let url = server_url.unwrap_or("");
    let fp = deployment_fingerprint.unwrap_or("");
    let payload = format!(
        "{request_id}\n{rule_id}\n{action_class}\n{canonical_call}\n{target_pattern}\n{session_id}\n{url}\n{fp}"
    );
    sha256_hex(payload.as_bytes())
}

fn generate_challenge_nonce() -> Result<String, ApproveError> {
    let mut bytes = [0u8; 32];
    fill_random_bytes(&mut bytes).map_err(|e| {
        ApproveError::StepUpFailed(format!("failed generating step-up challenge nonce: {e}"))
    })?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[must_use]
pub fn to_model_grade(grade: RequiredGrade) -> ApprovalGrade {
    match grade {
        RequiredGrade::G0Click => ApprovalGrade::G0,
        RequiredGrade::G1UserPresence => ApprovalGrade::G1,
        RequiredGrade::G2StepUp => ApprovalGrade::G2,
    }
}

#[must_use]
pub fn to_grant_scope(choice: ApprovalChoice) -> Option<GrantScope> {
    match choice {
        ApprovalChoice::Deny => None,
        ApprovalChoice::AllowOnce => Some(GrantScope::Once),
        ApprovalChoice::AllowSession => Some(GrantScope::Session),
        ApprovalChoice::AllowOneHour => Some(GrantScope::OneHour),
    }
}

#[must_use]
pub fn grade_label(grade: RequiredGrade) -> &'static str {
    match grade {
        RequiredGrade::G0Click => "Standard confirmation (G0)",
        RequiredGrade::G1UserPresence => "OS biometric / user presence (G1)",
        RequiredGrade::G2StepUp => "Elevated admin / separate principal step-up (G2)",
    }
}

#[must_use]
pub fn format_prompt_plain(prompt: &CanonicalApprovalPrompt) -> String {
    let mut lines = vec![
        format!("=== {} ===", prompt.heading),
        format!("Who:       {} (session: {})", prompt.who, prompt.session_id),
        format!("Action:    {} ({})", prompt.action_class, prompt.rule_id),
        format!("What:      {}", prompt.what),
        format!("Scope:     {}", prompt.target_pattern),
        format!("Why:       {}", prompt.why),
        format!("Changes:   {}", prompt.what_is_new),
        format!("Check:     {}", grade_label(prompt.required_grade)),
        format!(
            "Arm delay: {} ms (default focus: Deny)",
            prompt.arm_delay_ms
        ),
    ];
    if prompt.control_chars_stripped {
        lines.push(
            "Notice:    Bidirectional or control characters were removed from untrusted text."
                .to_owned(),
        );
    }
    if let Some(secs) = prompt.widening_time_lock_seconds {
        lines.push(format!("Time lock: {} seconds standalone user delay", secs));
    }
    if let (Some(url), Some(fp)) = (&prompt.join_server_url, &prompt.join_fingerprint) {
        lines.push(format!("Server:    {url}"));
        lines.push(format!("Root key:  {fp}"));
    }
    let short_nonce: String = prompt.challenge_nonce.chars().take(12).collect();
    let short_digest: String = prompt.action_digest.chars().take(12).collect();
    lines.push(format!("Reference: {short_nonce}:{short_digest}"));
    lines.join("\n")
}

#[must_use]
pub fn action_class_label(ac: ActionClass) -> &'static str {
    match ac {
        ActionClass::Exec => "process.exec",
        ActionClass::FileRead => "file.read",
        ActionClass::FileWrite => "file.write",
        ActionClass::FileDelete => "file.delete",
        ActionClass::NetConnect => "net.connect",
        ActionClass::NetRequest => "net.request",
        ActionClass::LlmRequest => "llm.request",
        ActionClass::McpConnect => "mcp.connect",
        ActionClass::McpCall => "mcp.call",
        ActionClass::CredUse => "cred.use",
        ActionClass::AgentSpawn => "agent.spawn",
        ActionClass::ConfigChange => "config.change",
        ActionClass::Elevate => "elevate",
        ActionClass::UiAct => "ui.act",
        ActionClass::DataFlow => "data.flow",
    }
}

pub fn parse_action_class(raw: &str) -> Result<ActionClass, ApproveError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "file.read" => Ok(ActionClass::FileRead),
        "file.write" => Ok(ActionClass::FileWrite),
        "file.delete" => Ok(ActionClass::FileDelete),
        "process.exec" | "exec" => Ok(ActionClass::Exec),
        "net.connect" => Ok(ActionClass::NetConnect),
        "network.egress" | "egress" | "net.request" => Ok(ActionClass::NetRequest),
        "llm.request" => Ok(ActionClass::LlmRequest),
        "mcp.connect" => Ok(ActionClass::McpConnect),
        "mcp.call" => Ok(ActionClass::McpCall),
        "cred.use" => Ok(ActionClass::CredUse),
        "agent.spawn" => Ok(ActionClass::AgentSpawn),
        "config.change" => Ok(ActionClass::ConfigChange),
        "elevate" => Ok(ActionClass::Elevate),
        "ui.act" => Ok(ActionClass::UiAct),
        "data.flow" => Ok(ActionClass::DataFlow),
        other => Err(ApproveError::DeniedOrInvalid(format!(
            "unrecognized action_class `{other}`"
        ))),
    }
}
