// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::LazyLock;

use clap::ValueEnum;
use grdr_crypto::sha256_hex;
use grdr_model::eval::essentials_pack;
use grdr_model::{ApprovalGrade, GrantScope, InstallProfile, PolicyRule};
use grdr_schema::special_actions::{
    SpecialActionClass, is_high_risk_action_class, special_action_class,
};
use grdr_strings::{Locale, MessageKey, sanitize_untrusted_text};
use grdr_ui_model::{ApprovalChoice, action_label_key, format_clock, say};
use grdr_wire::fill_random_bytes;
use grdr_wire::limits::embedded_limits;
use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};

use crate::error::ApproveError;
pub use crate::prompt_text::{
    PromptRow, ValueSize, action_class_label, format_prompt_plain, parse_action_class,
    prompt_notices, prompt_rows,
};

pub use grdr_ui_model::{FREEZE_TARGET, RESUME_TARGET};

const MILLIS_PER_SECOND: u64 = 1_000;
const ONE_HOUR_SECONDS: i64 = 3_600;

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
}

/// What a kill-switch approval does, resolved once from the sanitised target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchTarget {
    Freeze,
    Resume,
}

impl KillSwitchTarget {
    #[must_use]
    pub fn as_target(self) -> &'static str {
        match self {
            Self::Freeze => FREEZE_TARGET,
            Self::Resume => RESUME_TARGET,
        }
    }

    fn parse(raw: &str) -> Result<Self, ApproveError> {
        let target = raw.trim();
        if target.eq_ignore_ascii_case(FREEZE_TARGET) {
            Ok(Self::Freeze)
        } else if target.eq_ignore_ascii_case(RESUME_TARGET) {
            Ok(Self::Resume)
        } else {
            Err(ApproveError::DeniedOrInvalid(format!(
                "a kill switch approval names `{FREEZE_TARGET}` or `{RESUME_TARGET}`, not `{target}`"
            )))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeArg {
    Off,
    Watch,
    Ask,
    Block,
}

impl ModeArg {
    /// The word the daemon and `grdr mode set` use for this mode.
    #[must_use]
    pub fn wire(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Watch => "watch",
            Self::Ask => "ask",
            Self::Block => "block",
        }
    }

    /// The mode a daemon status reply names; any other word is no mode.
    #[must_use]
    pub fn from_wire(word: &str) -> Option<Self> {
        [Self::Off, Self::Watch, Self::Ask, Self::Block]
            .into_iter()
            .find(|mode| mode.wire() == word)
    }

    fn key(self) -> MessageKey {
        match self {
            Self::Off => MessageKey::ApproveModeOff,
            Self::Watch => MessageKey::ApproveModeWatch,
            Self::Ask => MessageKey::ApproveModeAsk,
            Self::Block => MessageKey::ApproveModeBlock,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptInput {
    pub locale: Locale,
    pub kind: ApprovalKind,
    pub install_profile: InstallProfile,
    pub managed_org: Option<String>,
    /// The daemon's receipt id; empty when the request did not start from a daemon receipt.
    pub request_id: String,
    pub agent_name: String,
    pub session_id: String,
    pub action_class: String,
    pub rule_id: String,
    /// The rule's title, shown instead of its id when a rule changes.
    pub rule_title: Option<String>,
    pub canonical_call: String,
    pub target_pattern: String,
    pub why: String,
    pub grade: RequiredGrade,
    /// A rule's mode before and after a widening.
    pub mode_change: Option<(ModeArg, ModeArg)>,
    pub server_url: Option<String>,
    pub deployment_fingerprint: Option<String>,
}

/// A decision button: the choice it records and the words on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptButton {
    pub choice: ApprovalChoice,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalApprovalPrompt {
    pub kind: ApprovalKind,
    pub install_profile: InstallProfile,
    pub locale: Locale,
    pub request_id: String,
    pub challenge_nonce: String,
    pub action_digest: String,
    pub heading: String,
    pub who: String,
    pub session_id: String,
    pub action_class: String,
    pub action_label: String,
    pub rule_id: String,
    pub rule_title: String,
    pub what: String,
    pub target_pattern: String,
    pub why: String,
    pub effects: Vec<String>,
    pub control_chars_stripped: bool,
    pub high_risk: bool,
    pub arm_delay_ms: u64,
    pub required_grade: RequiredGrade,
    pub default_choice: ApprovalChoice,
    pub choices: Vec<ApprovalChoice>,
    pub buttons: Vec<PromptButton>,
    pub kill_switch: Option<KillSwitchTarget>,
    /// The rule mode change a weaker-protection prompt asks for, when it is one.
    pub mode_change: Option<(ModeArg, ModeArg)>,
    pub widening_time_lock_seconds: Option<u64>,
    pub reference_chars: usize,
    pub join_server_url: Option<String>,
    pub join_fingerprint: Option<String>,
}

impl CanonicalApprovalPrompt {
    /// The words on the button that records `choice`.
    #[must_use]
    pub fn button_label(&self, choice: ApprovalChoice) -> String {
        self.buttons
            .iter()
            .find(|button| button.choice == choice)
            .map_or_else(
                || say(self.locale, MessageKey::ApproveButtonCancel, &[]),
                |button| button.label.clone(),
            )
    }
}

static ESSENTIALS_RULES: LazyLock<Vec<PolicyRule>> = LazyLock::new(|| essentials_pack().rules);

/// High risk comes from the pack rule's own metadata (a locked rule, or one that needs a
/// stronger approval than a click) and from the action classes the manifest declares.
fn is_high_risk(rule_id: &str, action_class: &str) -> bool {
    ESSENTIALS_RULES
        .iter()
        .find(|rule| rule.id == rule_id)
        .is_some_and(|rule| rule.locked || rule.min_grade >= ApprovalGrade::G1)
        || is_high_risk_action_class(action_class)
}

fn required_grade_for(input: &PromptInput, managed: bool) -> RequiredGrade {
    let protected = input.install_profile == InstallProfile::Protected;
    let grade = match input.kind {
        ApprovalKind::ConfirmJoinTeam => RequiredGrade::G2StepUp,
        ApprovalKind::ConfirmWidening => {
            if protected || managed || input.grade == RequiredGrade::G2StepUp {
                RequiredGrade::G2StepUp
            } else {
                RequiredGrade::G1UserPresence
            }
        }
        ApprovalKind::RequestException => {
            if protected || managed {
                RequiredGrade::G2StepUp
            } else {
                input.grade
            }
        }
        ApprovalKind::ApproveAction => {
            if protected && input.grade == RequiredGrade::G0Click {
                RequiredGrade::G1UserPresence
            } else {
                input.grade
            }
        }
    };
    // User profile: the grant-signing key shares the agent's uid, so every approval is G0.
    match input.install_profile {
        InstallProfile::User => RequiredGrade::G0Click,
        InstallProfile::Protected => grade,
    }
}

fn heading_key(kind: ApprovalKind, kill_switch: Option<KillSwitchTarget>) -> MessageKey {
    match (kind, kill_switch) {
        (ApprovalKind::ConfirmWidening, Some(KillSwitchTarget::Freeze)) => {
            MessageKey::ApproveHeadingFreeze
        }
        (ApprovalKind::ConfirmWidening, Some(KillSwitchTarget::Resume)) => {
            MessageKey::ApproveHeadingResume
        }
        (ApprovalKind::ApproveAction, _) => MessageKey::ApproveHeadingAction,
        (ApprovalKind::RequestException, _) => MessageKey::ApproveHeadingException,
        (ApprovalKind::ConfirmWidening, None) => MessageKey::ApproveHeadingWidening,
        (ApprovalKind::ConfirmJoinTeam, _) => MessageKey::ApproveHeadingJoin,
    }
}

fn lower_first(locale: Locale, text: &str) -> String {
    if locale != Locale::EnUs {
        return text.to_owned();
    }
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// The local clock time one hour from now, for the "Allow until" button.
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

struct EffectContext<'a> {
    locale: Locale,
    who: &'a str,
    action_label: &'a str,
    target: &'a str,
    rule_title: &'a str,
    mode_change: Option<(ModeArg, ModeArg)>,
}

fn effect_lines(
    kind: ApprovalKind,
    kill_switch: Option<KillSwitchTarget>,
    is_join: bool,
    ctx: &EffectContext<'_>,
) -> Vec<String> {
    let locale = ctx.locale;
    if is_join || kind == ApprovalKind::ConfirmJoinTeam {
        return vec![say(locale, MessageKey::ApproveEffectJoin, &[])];
    }
    match (kind, kill_switch) {
        (ApprovalKind::ConfirmWidening, Some(KillSwitchTarget::Freeze)) => {
            vec![say(locale, MessageKey::ApproveEffectFreeze, &[])]
        }
        (ApprovalKind::ConfirmWidening, Some(KillSwitchTarget::Resume)) => {
            vec![say(locale, MessageKey::ApproveEffectResume, &[])]
        }
        (ApprovalKind::ConfirmWidening, None) => match ctx.mode_change {
            Some((from, to)) => vec![mode_change_line(ctx, from, to)],
            None => vec![say(locale, MessageKey::ApproveEffectWidening, &[])],
        },
        (ApprovalKind::RequestException, _) => vec![say(
            locale,
            MessageKey::ApproveEffectException,
            &[
                ("agent", ctx.who),
                ("action", ctx.action_label),
                ("target", ctx.target),
            ],
        )],
        (ApprovalKind::ApproveAction, _) => vec![say(
            locale,
            MessageKey::ApproveEffectGrant,
            &[
                ("agent", ctx.who),
                ("action", &lower_first(locale, ctx.action_label)),
                ("target", ctx.target),
            ],
        )],
        (ApprovalKind::ConfirmJoinTeam, _) => Vec::new(),
    }
}

fn mode_change_line(ctx: &EffectContext<'_>, from: ModeArg, to: ModeArg) -> String {
    let locale = ctx.locale;
    say(
        locale,
        MessageKey::ApproveEffectModeChange,
        &[
            ("rule", ctx.rule_title),
            ("from", &say(locale, from.key(), &[])),
            ("to", &say(locale, to.key(), &[])),
        ],
    )
}

fn buttons_for(
    input: &PromptInput,
    kill_switch: Option<KillSwitchTarget>,
    choices: &[ApprovalChoice],
) -> Vec<PromptButton> {
    let locale = input.locale;
    let cancel = say(locale, MessageKey::ApproveButtonDeny, &[]);
    let abort = say(locale, MessageKey::ApproveButtonCancel, &[]);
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
        (ApprovalKind::RequestException, _) => {
            Some(say(locale, MessageKey::ApproveButtonSend, &[]))
        }
    };
    if let Some(label) = proceed {
        return vec![
            PromptButton {
                choice: ApprovalChoice::Deny,
                label: abort,
            },
            PromptButton {
                choice: ApprovalChoice::AllowOnce,
                label,
            },
        ];
    }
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

pub fn build_prompt(input: &PromptInput) -> Result<CanonicalApprovalPrompt, ApproveError> {
    let clean_call = sanitize_untrusted_text(&input.canonical_call);
    let control_chars_stripped = clean_call != input.canonical_call;

    let limits = embedded_limits()
        .map_err(|e| ApproveError::DeniedOrInvalid(format!("embedded limits unavailable: {e}")))?;
    let timelock_secs = limits.user_widening_timelock_s;

    let target_pattern = {
        let sanitised = sanitize_untrusted_text(&input.target_pattern);
        if sanitised.trim().is_empty() {
            clean_call.trim().to_owned()
        } else {
            sanitised.trim().to_owned()
        }
    };
    let is_kill_switch =
        special_action_class(&input.rule_id) == Some(SpecialActionClass::KillSwitch);
    let kill_switch = is_kill_switch
        .then(|| KillSwitchTarget::parse(&target_pattern))
        .transpose()?;

    let managed = input.managed_org.is_some();
    let required_grade = required_grade_for(input, managed);
    let high_risk = input.kind == ApprovalKind::ApproveAction
        && is_high_risk(&input.rule_id, &input.action_class);

    let arm_delay_ms = match input.kind {
        ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => {
            limits.prompt_arm_irreversible_ms
        }
        ApprovalKind::ApproveAction | ApprovalKind::RequestException => {
            if high_risk || required_grade == RequiredGrade::G2StepUp {
                limits.prompt_arm_irreversible_ms
            } else {
                limits.prompt_arm_default_ms
            }
        }
    };

    let choices = match input.kind {
        ApprovalKind::ApproveAction if !high_risk => vec![
            ApprovalChoice::Deny,
            ApprovalChoice::AllowOnce,
            ApprovalChoice::AllowSession,
            ApprovalChoice::AllowOneHour,
        ],
        ApprovalKind::ApproveAction
        | ApprovalKind::RequestException
        | ApprovalKind::ConfirmWidening
        | ApprovalKind::ConfirmJoinTeam => vec![ApprovalChoice::Deny, ApprovalChoice::AllowOnce],
    };

    // D-31: the time lock applies to standalone User profile widening. Freezing agent actions
    // strengthens protection and is exempt; resuming them releases it and is locked.
    let widening_time_lock_seconds = (input.kind == ApprovalKind::ConfirmWidening
        && input.install_profile == InstallProfile::User
        && !managed
        && kill_switch != Some(KillSwitchTarget::Freeze))
    .then_some(timelock_secs);

    let clean_action = sanitize_untrusted_text(&input.action_class);
    let clean_rule = sanitize_untrusted_text(&input.rule_id);
    let clean_session = sanitize_untrusted_text(&input.session_id);
    let clean_who = sanitize_untrusted_text(&input.agent_name);
    let clean_url = input.server_url.as_deref().map(sanitize_untrusted_text);
    let clean_fp = input
        .deployment_fingerprint
        .as_deref()
        .map(sanitize_untrusted_text);
    let rule_title = input
        .rule_title
        .as_deref()
        .map(sanitize_untrusted_text)
        .filter(|title| !title.trim().is_empty())
        .unwrap_or_else(|| say(input.locale, MessageKey::UiRuleUnnamed, &[]));
    let action_digest = compute_action_digest(&ActionDigestInput {
        request_id: &input.request_id,
        rule_id: &clean_rule,
        action_class: &clean_action,
        canonical_call: &clean_call,
        target_pattern: &target_pattern,
        session_id: &clean_session,
        server_url: clean_url.as_deref(),
        deployment_fingerprint: clean_fp.as_deref(),
    });
    let action_label = parse_action_class(&clean_action).map_or_else(
        |_| clean_action.clone(),
        |class| say(input.locale, action_label_key(class), &[]),
    );
    let effects = effect_lines(
        input.kind,
        kill_switch,
        special_action_class(&input.rule_id) == Some(SpecialActionClass::JoinTeam),
        &EffectContext {
            locale: input.locale,
            who: &clean_who,
            action_label: &action_label,
            target: &target_pattern,
            rule_title: &rule_title,
            mode_change: input.mode_change,
        },
    );

    let why = match input.mode_change {
        Some(_) if input.kind == ApprovalKind::ConfirmWidening => say(
            input.locale,
            MessageKey::ApproveWhyModeChange,
            &[("rule", &rule_title)],
        ),
        _ => sanitize_untrusted_text(&input.why),
    };

    Ok(CanonicalApprovalPrompt {
        kind: input.kind,
        install_profile: input.install_profile,
        locale: input.locale,
        request_id: input.request_id.clone(),
        challenge_nonce: generate_challenge_nonce()?,
        action_digest,
        heading: say(input.locale, heading_key(input.kind, kill_switch), &[]),
        who: clean_who,
        session_id: clean_session,
        action_class: clean_action,
        action_label,
        rule_id: clean_rule,
        rule_title,
        what: clean_call,
        target_pattern,
        why,
        effects,
        control_chars_stripped,
        high_risk,
        arm_delay_ms,
        required_grade,
        default_choice: ApprovalChoice::Deny,
        buttons: buttons_for(input, kill_switch, &choices),
        choices,
        kill_switch,
        mode_change: input.mode_change,
        widening_time_lock_seconds,
        reference_chars: usize::try_from(limits.dialog_reference_chars).unwrap_or(usize::MAX),
        join_server_url: clean_url,
        join_fingerprint: clean_fp,
    })
}

/// Whole seconds a delay of `millis` takes, rounded up, for the hint under the buttons.
#[must_use]
pub fn delay_seconds(millis: u64) -> u64 {
    millis.div_ceil(MILLIS_PER_SECOND)
}

pub struct ActionDigestInput<'a> {
    pub request_id: &'a str,
    pub rule_id: &'a str,
    pub action_class: &'a str,
    pub canonical_call: &'a str,
    pub target_pattern: &'a str,
    pub session_id: &'a str,
    pub server_url: Option<&'a str>,
    pub deployment_fingerprint: Option<&'a str>,
}

#[must_use]
pub fn compute_action_digest(input: &ActionDigestInput<'_>) -> String {
    let url = input.server_url.unwrap_or("");
    let fp = input.deployment_fingerprint.unwrap_or("");
    let payload = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{url}\n{fp}",
        input.request_id,
        input.rule_id,
        input.action_class,
        input.canonical_call,
        input.target_pattern,
        input.session_id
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
