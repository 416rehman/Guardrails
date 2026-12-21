// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The words of an approval: its labelled rows, notices and the plain-text form.

use grdr_model::{ActionClass, RequesterContainment};
use grdr_schema::special_actions::special_action_class;
use grdr_strings::{Locale, MessageKey};
use grdr_ui_model::{ApprovalChoice, action_class_id, format_clock, format_duration, say};
use jiff::{SignedDuration, Timestamp, tz::TimeZone};

use crate::error::ApproveError;
use crate::prompt::{
    ApprovalKind, CanonicalApprovalPrompt, KillSwitchTarget, PromptButton, PromptInput,
};

const ONE_HOUR_SECONDS: i64 = 3_600;

/// How much of a value the native dialog shows before it offers the full text; the limits are
/// `endpoint.prompts.dialog_*` in `contracts/limits.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueSize {
    Short,
    Medium,
    Long,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptRow {
    pub label: String,
    pub value: String,
    pub size: ValueSize,
}

fn row(label: String, value: String, size: ValueSize) -> PromptRow {
    PromptRow { label, value, size }
}

/// Labelled rows for every approval surface. An agent action asks who, what, where and why; a
/// device decision (freeze, resume, weaker protection, joining a team) asks why and what
/// changes, so the two never share a template.
#[must_use]
pub fn prompt_rows(prompt: &CanonicalApprovalPrompt) -> Vec<PromptRow> {
    match prompt.kind {
        ApprovalKind::ApproveAction | ApprovalKind::RequestException => action_rows(prompt),
        ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => device_rows(prompt),
        ApprovalKind::ConfirmRevokeGrant | ApprovalKind::ConfirmReload => vec![row(
            say(prompt.locale, MessageKey::ApproveRowAction, &[]),
            prompt.what.clone(),
            ValueSize::Medium,
        )],
    }
}

fn action_rows(prompt: &CanonicalApprovalPrompt) -> Vec<PromptRow> {
    let l = prompt.locale;
    let mut rows = vec![
        row(
            say(l, MessageKey::ApproveRowAgent, &[]),
            prompt.who.clone(),
            ValueSize::Short,
        ),
        row(
            say(l, MessageKey::ApproveRowAction, &[]),
            prompt.action_label.clone(),
            ValueSize::Short,
        ),
        row(
            say(l, MessageKey::ApproveRowTarget, &[]),
            prompt.what.clone(),
            ValueSize::Long,
        ),
    ];
    if prompt.requested_by == RequesterContainment::Contained {
        rows.insert(
            1,
            row(
                say(l, MessageKey::ApproveRowRequestedBy, &[]),
                say(l, MessageKey::CommonApprovalSandboxedLabel, &[]),
                ValueSize::Short,
            ),
        );
    }
    rows.extend(rule_rows(prompt));
    rows.push(row(
        say(l, MessageKey::ApproveRowWhy, &[]),
        prompt.why.clone(),
        ValueSize::Medium,
    ));
    if !prompt.session_id.is_empty() {
        rows.push(row(
            say(l, MessageKey::ApproveRowSession, &[]),
            prompt.session_id.clone(),
            ValueSize::Short,
        ));
    }
    for effect in &prompt.effects {
        rows.push(row(
            say(l, MessageKey::ApproveRowEffect, &[]),
            effect.clone(),
            ValueSize::Long,
        ));
    }
    let short_ref: String = prompt
        .challenge_nonce
        .chars()
        .take(prompt.reference_chars)
        .collect();
    rows.push(row(
        say(l, MessageKey::ApproveRowReference, &[]),
        short_ref,
        ValueSize::Short,
    ));
    rows
}

/// The rule's title, with its id beside it when the two differ.
fn rule_rows(prompt: &CanonicalApprovalPrompt) -> Vec<PromptRow> {
    let l = prompt.locale;
    let mut rows = vec![row(
        say(l, MessageKey::ApproveRowRule, &[]),
        prompt.rule_title.clone(),
        ValueSize::Short,
    )];
    if prompt.rule_title != prompt.rule_id {
        rows.push(row(
            say(l, MessageKey::ApproveRowRuleId, &[]),
            prompt.rule_id.clone(),
            ValueSize::Short,
        ));
    }
    rows
}

fn device_rows(prompt: &CanonicalApprovalPrompt) -> Vec<PromptRow> {
    let l = prompt.locale;
    let mut rows = vec![row(
        say(l, MessageKey::ApproveRowWhy, &[]),
        prompt.why.clone(),
        ValueSize::Medium,
    )];
    let effect_label = match prompt.kill_switch {
        Some(KillSwitchTarget::Freeze) => MessageKey::ApproveRowEffectFreeze,
        Some(KillSwitchTarget::Resume) => MessageKey::ApproveRowEffectResume,
        None if prompt.mode_change.is_some() => MessageKey::ApproveRowEffectMode,
        None => MessageKey::ApproveRowEffect,
    };
    for effect in &prompt.effects {
        rows.push(row(
            say(l, effect_label, &[]),
            effect.clone(),
            ValueSize::Medium,
        ));
    }
    if special_action_class(&prompt.rule_id).is_none() {
        if prompt.mode_change.is_some() {
            rows.push(row(
                say(l, MessageKey::ApproveRowRuleId, &[]),
                prompt.rule_id.clone(),
                ValueSize::Short,
            ));
        } else {
            rows.extend(rule_rows(prompt));
        }
    }
    if let Some(url) = &prompt.join_server_url {
        rows.push(row(
            say(l, MessageKey::ApproveRowServer, &[]),
            url.clone(),
            ValueSize::Long,
        ));
    }
    if let Some(fp) = &prompt.join_fingerprint {
        rows.push(row(
            say(l, MessageKey::ApproveRowFingerprint, &[]),
            fp.clone(),
            ValueSize::Long,
        ));
    }
    rows
}

#[must_use]
pub fn prompt_notices(prompt: &CanonicalApprovalPrompt) -> Vec<String> {
    let l = prompt.locale;
    let mut notices = Vec::new();
    if prompt.requested_by == RequesterContainment::Contained {
        notices.push(say(l, MessageKey::ApproveNoticeSandboxed, &[]));
    }
    if prompt.control_chars_stripped {
        notices.push(say(l, MessageKey::ApproveWarningStripped, &[]));
    }
    if prompt.high_risk {
        notices.push(say(
            l,
            MessageKey::ApproveNoticeHighRisk,
            &[(
                "duration",
                &format_duration(l, crate::prompt::delay_seconds(prompt.arm_delay_ms)),
            )],
        ));
    }
    if let Some(secs) = prompt.widening_time_lock_seconds {
        notices.push(say(
            l,
            MessageKey::ApproveNoticeTimeLock,
            &[("duration", &format_duration(l, secs))],
        ));
    }
    notices
}

#[must_use]
pub fn format_prompt_plain(prompt: &CanonicalApprovalPrompt) -> String {
    let mut lines = vec![prompt.heading.clone()];
    lines.extend(
        prompt_rows(prompt)
            .into_iter()
            .map(|row| format!("{}: {}", row.label, row.value)),
    );
    lines.extend(prompt_notices(prompt));
    lines.join("\n")
}

#[must_use]
pub fn action_class_label(ac: ActionClass) -> &'static str {
    action_class_id(ac)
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

pub(crate) fn buttons_for(
    input: &PromptInput,
    kill_switch: Option<KillSwitchTarget>,
    choices: &[ApprovalChoice],
) -> Vec<PromptButton> {
    let locale = input.locale;
    let proceed = match (input.kind, kill_switch) {
        (ApprovalKind::ApproveAction, _) => None,
        (ApprovalKind::ConfirmWidening, Some(KillSwitchTarget::Freeze)) => {
            Some(say(locale, MessageKey::ApproveButtonFreeze, &[]))
        }
        (ApprovalKind::ConfirmWidening, Some(KillSwitchTarget::Resume)) => {
            Some(say(locale, MessageKey::ApproveButtonResume, &[]))
        }
        (ApprovalKind::ConfirmWidening, None) => Some(input.mode_change.map_or_else(
            || say(locale, MessageKey::ApproveButtonConfirm, &[]),
            |(_, to)| {
                say(
                    locale,
                    MessageKey::ApproveButtonSwitch,
                    &[("mode", &say(locale, to.key(), &[]))],
                )
            },
        )),
        (ApprovalKind::ConfirmJoinTeam, _) => Some(say(locale, MessageKey::ApproveButtonJoin, &[])),
        (ApprovalKind::ConfirmRevokeGrant | ApprovalKind::ConfirmReload, _) => {
            Some(say(locale, MessageKey::ApproveButtonConfirm, &[]))
        }
        (ApprovalKind::RequestException, _) => {
            Some(say(locale, MessageKey::ApproveButtonSend, &[]))
        }
    };
    if let Some(label) = proceed {
        return vec![
            PromptButton {
                choice: ApprovalChoice::Deny,
                label: say(locale, MessageKey::ApproveButtonCancel, &[]),
            },
            PromptButton {
                choice: ApprovalChoice::AllowOnce,
                label,
            },
        ];
    }
    let cancel = say(locale, MessageKey::ApproveButtonDeny, &[]);
    choices
        .iter()
        .map(|choice| {
            let label = match choice {
                ApprovalChoice::Deny => cancel.clone(),
                ApprovalChoice::AllowOnce => say(locale, MessageKey::ApproveButtonAllowOnce, &[]),
                ApprovalChoice::AllowSession => {
                    say(locale, MessageKey::ApproveButtonAllowSession, &[])
                }
                ApprovalChoice::AllowOneHour => say(
                    locale,
                    MessageKey::ApproveButtonAllowHour,
                    &[("until", &one_hour_end_label(locale))],
                ),
            };
            PromptButton {
                choice: *choice,
                label,
            }
        })
        .collect()
}

fn one_hour_end_label(locale: Locale) -> String {
    Timestamp::now()
        .checked_add(SignedDuration::from_secs(ONE_HOUR_SECONDS))
        .map_or_else(
            |_| String::new(),
            |end| {
                let local = TimeZone::system().to_datetime(end);
                format_clock(locale, local.hour(), local.minute())
            },
        )
}
