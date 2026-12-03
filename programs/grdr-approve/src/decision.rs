// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::path::Path;
use std::time::{Duration, Instant};

use grdr_model::{ActionClass, GrantScope};
use grdr_os_clock::{Clock, SystemClock};
use grdr_schema::special_actions::{SpecialActionClass, special_action_class};
use grdr_ui_model::ApprovalChoice;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use serde::Serialize;

use crate::assertion::{ApprovalStatement, StatementPurpose};
use crate::error::ApproveError;
use crate::grant_flow::{
    ApprovalSpec, build_grant, command_statement, grant_signer, request_daemon_challenge,
    resolve_device_id, seal_grant, step_up_note, submit_grant, submit_note_command, submit_resume,
};
use crate::mode_change::bound_target;
use crate::os_presence::{EvidenceRequest, StepUpEvidence};
use crate::os_surface::{ApprovalSurface, TimeLockOutcome};
use crate::prompt::{
    ApprovalKind, CanonicalApprovalPrompt, DecisionStatus, KillSwitchTarget, RequiredGrade,
    to_grant_scope, to_model_grade,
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
    pub data_dir: &'a Path,
    pub local_endpoint: Option<&'a str>,
    pub daemon_device_id: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    KillSwitch,
    JoinTeam,
    Grant,
}

impl ApproveReport {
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
            Route::JoinTeam
        }
        (ApprovalKind::ConfirmWidening, _, Some(_)) => Route::KillSwitch,
        _ => Route::Grant,
    }
}

fn step_up_timeout_ms() -> Result<u64, ApproveError> {
    let limits = embedded_limits()
        .map_err(|e| ApproveError::StepUpFailed(format!("embedded limits unavailable: {e}")))?;
    Ok(limits.step_up_timeout_s.saturating_mul(MILLIS_PER_SECOND))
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
    daemon_challenge: String,
    target_pattern: String,
) -> ApprovalSpec {
    ApprovalSpec {
        request_id: fresh_request_id(),
        receipt_id: prompt.request_id.clone(),
        daemon_challenge,
        rule_id: prompt.rule_id.clone(),
        session_id: prompt.session_id.clone(),
        action_class: match route {
            Route::Grant if prompt.kind == ApprovalKind::ConfirmWidening => {
                ActionClass::ConfigChange
            }
            Route::KillSwitch | Route::JoinTeam | Route::Grant => action_class,
        },
        target_pattern,
        scope,
        grade: to_model_grade(prompt.required_grade),
        action_digest: prompt.action_digest.clone(),
        summary: prompt.heading.clone(),
    }
}

fn challenge_for(
    env: &DecisionEnv<'_>,
    prompt: &CanonicalApprovalPrompt,
) -> Result<String, ApproveError> {
    if prompt.required_grade == RequiredGrade::G0Click {
        return Ok(String::new());
    }
    request_daemon_challenge(env.profile, env.local_endpoint, &prompt.request_id)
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
    let route = route_for(prompt);
    if route == Route::JoinTeam {
        return Err(ApproveError::Unavailable(
            "joining a team needs a daemon join command, which this daemon does not have yet"
                .to_owned(),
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
        ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => GrantScope::Once,
    };
    if !wait_out_time_lock(surface, prompt)? {
        return Ok(ApproveReport::denied(
            prompt,
            "Cancelled during the time lock",
        ));
    }
    let device_id = resolve_device_id(env.profile, env.data_dir, env.daemon_device_id)?;
    let challenge = challenge_for(env, prompt)?;
    let spec = spec_for(
        prompt,
        route,
        scope,
        action_class,
        challenge,
        target_pattern,
    );
    let timeout_ms = step_up_timeout_ms()?;
    let collect = |statement: &ApprovalStatement| -> Result<StepUpEvidence, ApproveError> {
        surface.collect_evidence(&EvidenceRequest {
            grade: prompt.required_grade,
            install_profile: prompt.install_profile,
            statement,
            timeout_ms,
        })
    };

    let (grant_id, message) = match route {
        Route::KillSwitch => {
            let statement = command_statement(StatementPurpose::KillSwitch, device_id, &spec)?;
            let evidence = collect(&statement)?;
            let resp = if prompt.kill_switch == Some(KillSwitchTarget::Resume) {
                submit_resume(env.profile, env.local_endpoint)?
            } else {
                let note = step_up_note(&spec, Some(&statement), &evidence);
                submit_note_command(
                    env.profile,
                    env.local_endpoint,
                    LocalCommandKind::SetKillSwitch,
                    &note,
                )?
            };
            (Some(spec.request_id.clone()), resp.message)
        }
        Route::Grant => {
            let grant = build_grant(device_id, &spec)?;
            let unproven = step_up_note(
                &spec,
                None,
                &StepUpEvidence::Click {
                    verified_at_unix_ms: 0,
                },
            );
            let statement = ApprovalStatement::for_grant(&grant, &unproven);
            let evidence = collect(&statement)?;
            let note = step_up_note(&spec, None, &evidence);
            let signer = grant_signer(env.profile, env.data_dir)?;
            let sealed = seal_grant(&signer, grant, &note)?;
            let resp = submit_grant(env.profile, env.local_endpoint, &sealed)?;
            (Some(spec.request_id.clone()), resp.message)
        }
        Route::JoinTeam => (None, String::new()),
    };
    let status = match prompt.kind {
        ApprovalKind::ConfirmWidening
        | ApprovalKind::ConfirmJoinTeam
        | ApprovalKind::RequestException => DecisionStatus::ProposalSubmitted,
        ApprovalKind::ApproveAction => DecisionStatus::Approved,
    };
    Ok(ApproveReport {
        status,
        choice,
        grant_id,
        daemon_message: Some(message),
        prompt: prompt.clone(),
    })
}
