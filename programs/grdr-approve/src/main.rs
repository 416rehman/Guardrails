// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use grdr_model::{ActionClass, InstallProfile};
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::Locale;
use grdr_ui_model::ApprovalChoice;
use grdr_wire::peer_auth::Profile;
use serde::Serialize;

use grdr_approve::error::ApproveError;
use grdr_approve::ipc::{
    build_grant_with_evidence, default_data_dir, detect_active_profile, fetch_daemon_context,
    find_receipt_in_user_snapshot, submit_signed_grant, submit_widening_or_join_ipc,
};
use grdr_approve::os_surface::{
    ApprovalSurface, OsApprovalSurface, SurfaceMode, render_native_preview_png,
};
use grdr_approve::prompt::{
    ApprovalKind, CanonicalApprovalPrompt, DecisionStatus, PromptInput, RequiredGrade,
    action_class_label, build_prompt, parse_action_class, to_grant_scope, to_model_grade,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliProfile {
    User,
    Protected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum UiModeArg {
    Auto,
    Native,
    Tty,
    JsonPreview,
}

#[derive(Debug, Parser)]
#[command(
    name = "grdr-approve",
    about = "Guardrails ADR OS-native approval and step-up prompt"
)]
struct Cli {
    #[arg(long, value_enum, default_value = "approve-action")]
    kind: ApprovalKind,
    #[arg(long)]
    receipt: Option<String>,
    #[arg(long)]
    rule_id: Option<String>,
    #[arg(long)]
    agent: Option<String>,
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long)]
    action_class: Option<String>,
    #[arg(long)]
    canonical_call: Option<String>,
    #[arg(long)]
    target_pattern: Option<String>,
    #[arg(long)]
    why: Option<String>,
    #[arg(long)]
    what_is_new: Option<String>,
    #[arg(long, value_enum, default_value = "g1-user-presence")]
    grade: RequiredGrade,
    #[arg(long, value_enum)]
    profile: Option<CliProfile>,
    #[arg(long)]
    server_url: Option<String>,
    #[arg(long)]
    fingerprint: Option<String>,
    #[arg(long)]
    local_endpoint: Option<String>,
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "auto")]
    ui: UiModeArg,
    #[arg(long)]
    snap_native_png: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Debug, Serialize)]
struct ApproveReport {
    status: DecisionStatus,
    choice: ApprovalChoice,
    grant_id: Option<String>,
    daemon_message: Option<String>,
    prompt: CanonicalApprovalPrompt,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(report) => {
            if cli.json {
                if let Ok(json) = serde_json::to_string_pretty(&report) {
                    println!("{json}");
                }
            } else if cli.ui != UiModeArg::JsonPreview {
                println!(
                    "Decision: {} (status: {:?})",
                    report.choice.label(),
                    report.status
                );
            }
            match report.status {
                DecisionStatus::Denied => ExitCode::from(1),
                DecisionStatus::Approved
                | DecisionStatus::ProposalSubmitted
                | DecisionStatus::TimeLocked => ExitCode::SUCCESS,
            }
        }
        Err(err) => {
            eprintln!("{err}");
            match err {
                ApproveError::DeniedOrInvalid(_) => ExitCode::from(2),
                ApproveError::StepUpFailed(_) => ExitCode::from(4),
                ApproveError::DaemonIpc(_) => ExitCode::from(5),
            }
        }
    }
}

fn run(cli: &Cli) -> Result<ApproveReport, ApproveError> {
    let profile_override = cli.profile.map(|p| match p {
        CliProfile::User => Profile::User,
        CliProfile::Protected => Profile::Protected,
    });
    let profile = detect_active_profile(profile_override);
    let is_preview = cli.ui == UiModeArg::JsonPreview || cli.snap_native_png.is_some();
    let context = if is_preview {
        fetch_daemon_context(profile, cli.local_endpoint.as_deref()).ok()
    } else {
        Some(fetch_daemon_context(
            profile,
            cli.local_endpoint.as_deref(),
        )?)
    };

    let data_dir = default_data_dir(profile, cli.data_dir.as_deref());
    let matched_receipt = if let Some(ref wanted) = cli.receipt {
        let from_ipc = context.as_ref().and_then(|ctx| {
            ctx.receipts
                .iter()
                .find(|r| r.receipt_id == *wanted || r.attempt_id == *wanted)
                .cloned()
        });
        let found = match from_ipc {
            Some(r) => Some(r),
            None => find_receipt_in_user_snapshot(profile, &data_dir, wanted)?,
        };
        let Some(rcpt) = found else {
            return Err(ApproveError::DeniedOrInvalid(format!(
                "receipt `{wanted}` was not found in daemon ledger"
            )));
        };
        Some(rcpt)
    } else if is_preview {
        context
            .as_ref()
            .and_then(|ctx| ctx.receipts.last().cloned())
    } else {
        None
    };

    if matched_receipt.is_none() && !is_preview {
        validate_explicit_inputs(cli)?;
    }

    let install_profile = context.as_ref().map_or(
        match profile {
            Profile::Protected => InstallProfile::Protected,
            Profile::User | Profile::Inherited => InstallProfile::User,
        },
        |ctx| ctx.install_profile,
    );
    let managed_org = context.as_ref().and_then(|ctx| ctx.managed_org.clone());

    let (rule_id, agent_name, session_id, canonical_call, target_pattern, why, action_class_str) =
        if let Some(ref rcpt) = matched_receipt {
            validate_receipt_immutable(cli, rcpt)?;
            (
                rcpt.rule_id
                    .clone()
                    .unwrap_or_else(|| "essentials.policy".to_owned()),
                rcpt.agent_name.clone(),
                rcpt.session_id.clone(),
                rcpt.target.clone(),
                rcpt.target.clone(),
                rcpt.reason.clone(),
                action_class_label(rcpt.action_class).to_owned(),
            )
        } else {
            let call = cli.canonical_call.clone().unwrap_or_else(|| {
                cli.target_pattern
                    .clone()
                    .unwrap_or_else(|| "~/.ssh/id_ed25519".to_owned())
            });
            let pattern = cli.target_pattern.clone().unwrap_or_else(|| call.clone());
            let ac = match cli.action_class.as_deref() {
                Some(raw) => action_class_label(parse_action_class(raw)?).to_owned(),
                None => match cli.kind {
                    ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => {
                        "config.change".to_owned()
                    }
                    ApprovalKind::ApproveAction | ApprovalKind::RequestException => {
                        "file.read".to_owned()
                    }
                },
            };
            let r_id = cli.rule_id.clone().unwrap_or_else(|| match cli.kind {
                ApprovalKind::ConfirmJoinTeam => "enrol.join".to_owned(),
                _ => "essentials.cred-store.read".to_owned(),
            });
            let agent = cli.agent.clone().unwrap_or_else(|| match cli.kind {
                ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => "CLI".to_owned(),
                _ => "Claude Code".to_owned(),
            });
            let sess = cli.session_id.clone().unwrap_or_else(|| match cli.kind {
                ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam => "local".to_owned(),
                _ => "sess-preview".to_owned(),
            });
            let reason = cli.why.clone().unwrap_or_else(|| {
                "Approval requested before accessing protected resource.".to_owned()
            });
            (r_id, agent, sess, call, pattern, reason, ac)
        };
    let what_is_new = cli.what_is_new.clone().unwrap_or_else(|| match cli.kind {
        ApprovalKind::ApproveAction => {
            "Allows the matching scoped action for the chosen grant duration.".to_owned()
        }
        ApprovalKind::RequestException => {
            "Submits a scoped policy exception proposal for review.".to_owned()
        }
        ApprovalKind::ConfirmWidening => {
            "Reduces enforcement strength after confirmation.".to_owned()
        }
        ApprovalKind::ConfirmJoinTeam => {
            "Connects this endpoint to the named team server.".to_owned()
        }
    });
    let action_class = parse_action_class(&action_class_str)?;

    let prompt = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: cli.kind,
        install_profile,
        managed_org,
        request_id: matched_receipt
            .as_ref()
            .map(|r| r.receipt_id.clone())
            .or_else(|| cli.receipt.clone())
            .unwrap_or_else(|| "req-local".to_owned()),
        agent_name,
        session_id,
        action_class: action_class_str,
        rule_id,
        canonical_call,
        target_pattern,
        why,
        what_is_new,
        grade: cli.grade,
        server_url: cli.server_url.clone(),
        deployment_fingerprint: cli.fingerprint.clone(),
    })?;

    if let Some(ref png_path) = cli.snap_native_png {
        render_native_preview_png(&prompt, png_path)?;
        return Ok(ApproveReport {
            status: DecisionStatus::Denied,
            choice: ApprovalChoice::Deny,
            grant_id: None,
            daemon_message: Some("native preview captured".to_owned()),
            prompt,
        });
    }

    if cli.ui == UiModeArg::JsonPreview {
        if let Ok(json) = serde_json::to_string_pretty(&prompt) {
            println!("{json}");
        }
        return Ok(ApproveReport {
            status: DecisionStatus::Denied,
            choice: ApprovalChoice::Deny,
            grant_id: None,
            daemon_message: Some("preview only".to_owned()),
            prompt,
        });
    }

    let surface = OsApprovalSurface {
        mode: match cli.ui {
            UiModeArg::Native => SurfaceMode::Native,
            UiModeArg::Tty => SurfaceMode::Terminal,
            UiModeArg::Auto | UiModeArg::JsonPreview => SurfaceMode::Auto,
        },
    };
    execute_approval_decision(cli, profile, &data_dir, &surface, &prompt, action_class)
}

fn validate_receipt_immutable(
    cli: &Cli,
    rcpt: &grdr_model::DecisionReceipt,
) -> Result<(), ApproveError> {
    if cli
        .rule_id
        .as_deref()
        .is_some_and(|v| Some(v) != rcpt.rule_id.as_deref())
        || cli.agent.as_deref().is_some_and(|v| v != rcpt.agent_name)
        || cli
            .session_id
            .as_deref()
            .is_some_and(|v| v != rcpt.session_id)
        || cli
            .canonical_call
            .as_deref()
            .is_some_and(|v| v != rcpt.target)
        || cli
            .target_pattern
            .as_deref()
            .is_some_and(|v| v != rcpt.target)
        || cli.why.as_deref().is_some_and(|v| v != rcpt.reason)
        || cli
            .action_class
            .as_deref()
            .map(parse_action_class)
            .transpose()?
            .is_some_and(|ac| ac != rcpt.action_class)
    {
        return Err(ApproveError::DeniedOrInvalid(
            "CLI flags cannot override daemon-verified --receipt fields".to_owned(),
        ));
    }
    Ok(())
}

fn validate_explicit_inputs(cli: &Cli) -> Result<(), ApproveError> {
    let has_target = cli.canonical_call.is_some() || cli.target_pattern.is_some();
    let missing = match cli.kind {
        ApprovalKind::ApproveAction => {
            cli.rule_id.is_none()
                || cli.agent.is_none()
                || cli.session_id.is_none()
                || cli.action_class.is_none()
                || cli.why.is_none()
                || !has_target
        }
        ApprovalKind::RequestException => {
            cli.rule_id.is_none()
                || cli.agent.is_none()
                || cli.session_id.is_none()
                || cli.why.is_none()
                || !has_target
        }
        ApprovalKind::ConfirmWidening => cli.rule_id.is_none() || cli.why.is_none() || !has_target,
        ApprovalKind::ConfirmJoinTeam => {
            cli.server_url.is_none() || cli.fingerprint.is_none() || cli.why.is_none()
        }
    };
    if missing {
        return Err(ApproveError::DeniedOrInvalid(
            "missing required explicit approval inputs outside preview mode".to_owned(),
        ));
    }
    Ok(())
}

fn execute_approval_decision(
    cli: &Cli,
    profile: Profile,
    data_dir: &std::path::Path,
    surface: &dyn ApprovalSurface,
    prompt: &CanonicalApprovalPrompt,
    action_class: ActionClass,
) -> Result<ApproveReport, ApproveError> {
    let choice = surface.present_prompt(prompt)?;
    if choice == ApprovalChoice::Deny {
        return Ok(ApproveReport {
            status: DecisionStatus::Denied,
            choice,
            grant_id: None,
            daemon_message: Some("Denied by user".to_owned()),
            prompt: prompt.clone(),
        });
    }

    let install_profile = prompt.install_profile;
    let evidence = surface.verify_presence_bound(
        prompt.required_grade,
        install_profile,
        &prompt.why,
        &prompt.challenge_nonce,
        &prompt.action_digest,
    )?;
    if !evidence.verified
        || evidence.grade != prompt.required_grade
        || evidence.challenge_nonce != prompt.challenge_nonce
        || evidence.action_digest != prompt.action_digest
    {
        return Err(ApproveError::StepUpFailed(
            "OS verification evidence failed binding or grade validation".to_owned(),
        ));
    }

    let mono = SystemClock::new()
        .boot_uptime()
        .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1));
    let grant_id = format!("gr-aprv-{}-{mono}", std::process::id());

    if matches!(
        prompt.kind,
        ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam
    ) {
        let is_join = prompt.kind == ApprovalKind::ConfirmJoinTeam;
        let target = if is_join {
            prompt
                .join_server_url
                .clone()
                .unwrap_or_else(|| prompt.target_pattern.clone())
        } else {
            prompt.target_pattern.clone()
        };
        let resp = submit_widening_or_join_ipc(
            profile,
            cli.local_endpoint.as_deref(),
            data_dir,
            grant_id.clone(),
            prompt.rule_id.clone(),
            prompt.session_id.clone(),
            target,
            to_model_grade(prompt.required_grade),
            &evidence,
            is_join,
        )?;
        let status = if prompt.widening_time_lock_seconds.is_some() {
            DecisionStatus::TimeLocked
        } else {
            DecisionStatus::ProposalSubmitted
        };
        return Ok(ApproveReport {
            status,
            choice,
            grant_id: (!is_join).then_some(grant_id),
            daemon_message: Some(resp.message),
            prompt: prompt.clone(),
        });
    }

    let Some(scope) = to_grant_scope(choice) else {
        return Ok(ApproveReport {
            status: DecisionStatus::Denied,
            choice: ApprovalChoice::Deny,
            grant_id: None,
            daemon_message: Some("Denied".to_owned()),
            prompt: prompt.clone(),
        });
    };
    let grant = build_grant_with_evidence(
        profile,
        data_dir,
        grant_id.clone(),
        prompt.rule_id.clone(),
        prompt.session_id.clone(),
        action_class,
        prompt.target_pattern.clone(),
        scope,
        to_model_grade(prompt.required_grade),
        &evidence,
    )?;
    let resp = submit_signed_grant(profile, cli.local_endpoint.as_deref(), &grant)?;
    let status = if prompt.kind == ApprovalKind::RequestException {
        DecisionStatus::ProposalSubmitted
    } else {
        DecisionStatus::Approved
    };
    Ok(ApproveReport {
        status,
        choice,
        grant_id: Some(grant_id),
        daemon_message: Some(resp.message),
        prompt: prompt.clone(),
    })
}
