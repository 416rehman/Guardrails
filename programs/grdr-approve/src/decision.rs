// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::time::{Duration, Instant};

use grdr_model::{ActionClass, ApprovalGrade, GrantScope, InstallProfile};
use grdr_os_clock::{Clock, SystemClock};
use grdr_schema::special_actions::{SpecialActionClass, special_action_class};
use grdr_strings::MessageKey;
use grdr_ui_model::{ApprovalChoice, say};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use serde::Serialize;

use crate::assertion::{ApprovalStatement, StatementPurpose};
use crate::error::ApproveError;
use crate::grant_flow::{
    ApprovalSpec, build_grant, command_statement, ensure_statement_unexpired,
    prepare_statement_with, resolve_device_id, seal_grant, step_up_note, submit_grant_with,
    submit_note_command_with,
};
use crate::ipc::{LiveDaemonClient, LocalDaemonClient};
use crate::mode_change::bound_target;
use crate::os_presence::{EvidenceRequest, StepUpEvidence};
use crate::os_surface::{ApprovalSurface, TimeLockOutcome};
use crate::prompt::{
    ApprovalKind, CanonicalApprovalPrompt, DecisionStatus, RequiredGrade, to_grant_scope,
    to_model_grade,
};

const MILLIS_PER_SECOND: u64 = 1_000;

#[derive(Clone, Debug, Serialize)]
pub struct ApproveReport {
    pub status: DecisionStatus,
    pub choice: ApprovalChoice,
    pub grant_id: Option<String>,
    pub daemon_message: Option<String>,
    pub prompt: CanonicalApprovalPrompt,
}

pub struct DecisionEnv<'a> {
    pub profile: Profile,
    pub local_endpoint: Option<&'a str>,
    pub daemon_device_id: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Command(StatementPurpose, LocalCommandKind),
    Grant,
}

impl ApproveReport {
    /// The line a person reads when the helper ends without `--json`, in the prompt's language.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let locale = self.prompt.locale;
        let outcome_key = match self.status {
            DecisionStatus::ProposalSubmitted => MessageKey::ApproveOutcomeProposalSubmitted,
            DecisionStatus::Approved | DecisionStatus::Denied => self.choice.outcome_key(),
        };
        say(
            locale,
            MessageKey::ApproveCliDecision,
            &[("outcome", &say(locale, outcome_key, &[]))],
        )
    }

    fn denied(prompt: &CanonicalApprovalPrompt, message: &str) -> Self {
        Self {
            status: DecisionStatus::Denied,
            choice: ApprovalChoice::Deny,
            grant_id: None,
            daemon_message: Some(message.to_owned()),
            prompt: prompt.clone(),
        }
    }
}

fn route_for(prompt: &CanonicalApprovalPrompt) -> Route {
    match (
        prompt.kind,
        special_action_class(&prompt.rule_id),
        prompt.kill_switch,
    ) {
        (ApprovalKind::ConfirmJoinTeam, _, _) | (_, Some(SpecialActionClass::JoinTeam), _) => {
            Route::Command(StatementPurpose::JoinTeam, LocalCommandKind::Reload)
        }
        (ApprovalKind::ConfirmWidening, _, Some(_)) => Route::Command(
            StatementPurpose::KillSwitch,
            LocalCommandKind::SetKillSwitch,
        ),
        (ApprovalKind::ConfirmRevokeGrant, _, _) => {
            Route::Command(StatementPurpose::RevokeGrant, LocalCommandKind::RevokeGrant)
        }
        (ApprovalKind::ConfirmReload, _, _) => {
            Route::Command(StatementPurpose::Reload, LocalCommandKind::Reload)
        }
        _ => Route::Grant,
    }
}

fn step_up_timeout_secs() -> Result<u64, ApproveError> {
    let limits = embedded_limits()
        .map_err(|e| ApproveError::StepUpFailed(format!("embedded limits unavailable: {e}")))?;
    Ok(limits.step_up_timeout_s)
}

fn fresh_request_id() -> String {
    let mono = SystemClock::new()
        .boot_uptime()
        .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1));
    format!("gr-aprv-{}-{mono}", std::process::id())
}

fn spec_for(
    prompt: &CanonicalApprovalPrompt,
    route: Route,
    scope: GrantScope,
    action_class: ActionClass,
    target_pattern: String,
) -> ApprovalSpec {
    let grade = match (prompt.install_profile, prompt.required_grade) {
        (InstallProfile::User, RequiredGrade::G1UserPresence) => ApprovalGrade::G0,
        (_, grade) => to_model_grade(grade),
    };
    ApprovalSpec {
        request_id: fresh_request_id(),
        receipt_id: prompt.request_id.clone(),
        daemon_challenge: String::new(),
        rule_id: prompt.rule_id.clone(),
        session_id: prompt.session_id.clone(),
        action_class: match route {
            Route::Grant if prompt.kind == ApprovalKind::ConfirmWidening => {
                ActionClass::ConfigChange
            }
            Route::Command(..) | Route::Grant => action_class,
        },
        target_pattern,
        scope,
        grade,
        action_digest: prompt.action_digest.clone(),
        summary: prompt.heading.clone(),
    }
}

/// Waits out the User profile time lock before anything is submitted; the person can cancel.
fn wait_out_time_lock(
    surface: &dyn ApprovalSurface,
    prompt: &CanonicalApprovalPrompt,
) -> Result<bool, ApproveError> {
    let Some(secs) = prompt.widening_time_lock_seconds else {
        return Ok(true);
    };
    let started = Instant::now();
    let outcome = surface.wait_time_lock(prompt, secs)?;
    Ok(outcome == TimeLockOutcome::Elapsed && started.elapsed() >= Duration::from_secs(secs))
}

pub fn execute_approval_decision(
    env: &DecisionEnv<'_>,
    surface: &dyn ApprovalSurface,
    prompt: &CanonicalApprovalPrompt,
    action_class: ActionClass,
) -> Result<ApproveReport, ApproveError> {
    execute_approval_decision_with_client(env, surface, &LiveDaemonClient, prompt, action_class)
}

pub fn execute_approval_decision_with_client(
    env: &DecisionEnv<'_>,
    surface: &dyn ApprovalSurface,
    client: &dyn LocalDaemonClient,
    prompt: &CanonicalApprovalPrompt,
    action_class: ActionClass,
) -> Result<ApproveReport, ApproveError> {
    if env.profile == Profile::Protected && env.local_endpoint.is_some() {
        return Err(ApproveError::DeniedOrInvalid(
            "Protected profile prohibits local endpoint overrides".to_owned(),
        ));
    }
    let daemon_protected = env.profile == Profile::Protected;
    let prompt_protected = prompt.install_profile == InstallProfile::Protected;
    if daemon_protected != prompt_protected {
        return Err(ApproveError::StepUpFailed(
            "approval prompt install profile does not match daemon profile".to_owned(),
        ));
    }
    if daemon_protected && prompt.required_grade == RequiredGrade::G0Click {
        return Err(ApproveError::StepUpFailed(
            "Protected profile forbids click-only G0 authorization".to_owned(),
        ));
    }
    let route = route_for(prompt);
    if matches!(route, Route::Command(StatementPurpose::JoinTeam, _))
        && env.profile == Profile::User
    {
        return Err(ApproveError::Unavailable(
            "Joining a team requires an enrolled G2 approver".to_owned(),
        ));
    }
    let target_pattern = match prompt.kill_switch {
        Some(target) => target.as_target().to_owned(),
        None => bound_target(&prompt.rule_id, prompt.mode_change, &prompt.target_pattern)?,
    };
    let choice = surface.present_prompt(prompt)?;
    if choice == ApprovalChoice::Deny {
        return Ok(ApproveReport::denied(prompt, "Denied by user"));
    }
    let scope = match prompt.kind {
        ApprovalKind::ApproveAction | ApprovalKind::RequestException => {
            let Some(scope) = to_grant_scope(choice) else {
                return Ok(ApproveReport::denied(prompt, "Denied"));
            };
            scope
        }
        ApprovalKind::ConfirmWidening
        | ApprovalKind::ConfirmJoinTeam
        | ApprovalKind::ConfirmRevokeGrant
        | ApprovalKind::ConfirmReload => GrantScope::Once,
    };
    let is_kill_switch = matches!(route, Route::Command(StatementPurpose::KillSwitch, _));
    if !is_kill_switch && !wait_out_time_lock(surface, prompt)? {
        return Ok(ApproveReport::denied(
            prompt,
            "Cancelled during the time lock",
        ));
    }
    let device_id = resolve_device_id(env.daemon_device_id)?;
    let mut spec = spec_for(prompt, route, scope, action_class, target_pattern);
    spec.receipt_id.clear();
    let timeout_s = step_up_timeout_secs()?;
    let timeout_ms = timeout_s.saturating_mul(MILLIS_PER_SECOND);
    let challenge_ttl_s = if is_kill_switch {
        timeout_s.saturating_add(prompt.widening_time_lock_seconds.unwrap_or(0))
    } else {
        timeout_s
    };
    let collect = |statement: &ApprovalStatement| -> Result<StepUpEvidence, ApproveError> {
        surface.collect_evidence(&EvidenceRequest {
            grade: prompt.required_grade,
            install_profile: prompt.install_profile,
            statement,
            timeout_ms,
        })
    };

    let (grant_id, message) = match route {
        Route::Command(purpose, command) => {
            let statement = command_statement(purpose, device_id, &spec)?;
            let prepared_at = Instant::now();
            let statement =
                prepare_statement_with(client, env.profile, env.local_endpoint, &statement)?;
            if is_kill_switch && !wait_out_time_lock(surface, prompt)? {
                return Ok(ApproveReport::denied(
                    prompt,
                    "Cancelled during the time lock",
                ));
            }
            ensure_statement_unexpired(&statement, prepared_at, challenge_ttl_s)?;
            let evidence = collect(&statement)?;
            ensure_statement_unexpired(&statement, prepared_at, challenge_ttl_s)?;
            spec.receipt_id.clone_from(&statement.receipt_id);
            spec.daemon_challenge
                .clone_from(&statement.daemon_challenge);
            let note = step_up_note(&spec, Some(&statement), Some(&evidence));
            let response =
                submit_note_command_with(client, env.profile, env.local_endpoint, command, &note)?;
            (Some(spec.request_id.clone()), response.message)
        }
        Route::Grant => {
            let grant = build_grant(device_id, &spec)?;
            let unproven = step_up_note(&spec, None, None);
            let statement = ApprovalStatement::for_grant(&grant, &unproven);
            let prepared_at = Instant::now();
            let statement =
                prepare_statement_with(client, env.profile, env.local_endpoint, &statement)?;
            ensure_statement_unexpired(&statement, prepared_at, challenge_ttl_s)?;
            spec.receipt_id.clone_from(&statement.receipt_id);
            spec.daemon_challenge
                .clone_from(&statement.daemon_challenge);
            let evidence = collect(&statement)?;
            ensure_statement_unexpired(&statement, prepared_at, challenge_ttl_s)?;
            let note = step_up_note(&spec, None, Some(&evidence));
            let sealed = seal_grant(grant, &note)?;
            let resp = submit_grant_with(client, env.profile, env.local_endpoint, &sealed)?;
            (Some(spec.request_id.clone()), resp.message)
        }
    };
    let status = match prompt.kind {
        ApprovalKind::ConfirmWidening
        | ApprovalKind::ConfirmJoinTeam
        | ApprovalKind::RequestException => DecisionStatus::ProposalSubmitted,
        ApprovalKind::ApproveAction
        | ApprovalKind::ConfirmRevokeGrant
        | ApprovalKind::ConfirmReload => DecisionStatus::Approved,
    };
    Ok(ApproveReport {
        status,
        choice,
        grant_id,
        daemon_message: Some(message),
        prompt: prompt.clone(),
    })
}
