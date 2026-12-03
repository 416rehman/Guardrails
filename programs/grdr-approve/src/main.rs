// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use grdr_model::{ActionClass, InstallProfile};
use grdr_schema::special_actions::{SpecialActionClass, rule_id_for_class};
use grdr_strings::BRAND_SHORT_NAME;
#[cfg(feature = "dev")]
use grdr_ui_model::ApprovalChoice;
use grdr_ui_model::{detect_locale, locale_from_tag};
use grdr_wire::approval::RELOAD_TARGET;
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

use grdr_approve::decision::{ApproveReport, DecisionEnv, execute_approval_decision};
use grdr_approve::error::ApproveError;
use grdr_approve::ipc::{
    default_data_dir, detect_active_profile, fetch_approval_target, fetch_daemon_context,
    find_receipt_in_user_snapshot,
};
use grdr_approve::mode_change::{DaemonMode, bound_target, resolve_mode_change};
use grdr_approve::os_presence::enrol_platform_approver;
#[cfg(feature = "dev")]
use grdr_approve::os_surface::render_native_preview_png;
use grdr_approve::os_surface::{OsApprovalSurface, SurfaceMode};
use grdr_approve::prompt::{
    ApprovalKind, DecisionStatus, ModeArg, PromptInput, RequiredGrade, action_class_label,
    build_prompt, parse_action_class,
};

const MILLIS_PER_SECOND: u64 = 1_000;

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
    #[cfg(feature = "dev")]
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
    #[arg(long, value_enum)]
    from_mode: Option<ModeArg>,
    #[arg(long, value_enum)]
    to_mode: Option<ModeArg>,
    /// The language tag the caller shows its own screens in, such as `de-DE`.
    #[arg(long)]
    locale: Option<String>,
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
    #[cfg(feature = "dev")]
    #[arg(long)]
    snap_native_png: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    /// Create or read this user's approver key and print its public half for enrolment.
    #[arg(long)]
    enrol_authenticator: bool,
}

fn main() -> ExitCode {
    #[cfg(windows)]
    grdr_ui_model::set_os_locale_tag(grdr_peer_os::windows_user_locale_tag());
    let cli = Cli::parse();
    let outcome = if cli.enrol_authenticator {
        enrol_authenticator()
    } else {
        run(&cli).map(|report| finish(&cli, &report))
    };
    outcome.unwrap_or_else(|err| {
        eprintln!("{err}");
        match err {
            ApproveError::DeniedOrInvalid(_) => ExitCode::from(2),
            ApproveError::StepUpFailed(_) => ExitCode::from(4),
            ApproveError::DaemonIpc(_) => ExitCode::from(5),
            ApproveError::Unavailable(_) => ExitCode::from(6),
        }
    })
}

fn is_json_preview(cli: &Cli) -> bool {
    #[cfg(feature = "dev")]
    {
        cli.ui == UiModeArg::JsonPreview
    }
    #[cfg(not(feature = "dev"))]
    {
        let _ = cli;
        false
    }
}

fn is_native_snapshot(cli: &Cli) -> bool {
    #[cfg(feature = "dev")]
    {
        cli.snap_native_png.is_some()
    }
    #[cfg(not(feature = "dev"))]
    {
        let _ = cli;
        false
    }
}

fn finish(cli: &Cli, report: &ApproveReport) -> ExitCode {
    if cli.json {
        if let Ok(json) = serde_json::to_string_pretty(report) {
            println!("{json}");
        }
    } else if !is_json_preview(cli) {
        println!(
            "Decision: {} (status: {:?})",
            report.choice.label(),
            report.status
        );
    }
    match report.status {
        DecisionStatus::Denied => ExitCode::from(1),
        DecisionStatus::Approved | DecisionStatus::ProposalSubmitted => ExitCode::SUCCESS,
    }
}

fn run(cli: &Cli) -> Result<ApproveReport, ApproveError> {
    let profile_override = cli.profile.map(|p| match p {
        CliProfile::User => Profile::User,
        CliProfile::Protected => Profile::Protected,
    });
    let profile = detect_active_profile(profile_override);
    let is_preview = is_json_preview(cli) || is_native_snapshot(cli);
    let context = if is_preview {
        fetch_daemon_context(profile, cli.local_endpoint.as_deref()).ok()
    } else {
        Some(fetch_daemon_context(
            profile,
            cli.local_endpoint.as_deref(),
        )?)
    };

    let data_dir = default_data_dir(profile, cli.data_dir.as_deref());
    let maintenance = matches!(
        cli.kind,
        ApprovalKind::ConfirmReload | ApprovalKind::ConfirmRevokeGrant
    );
    let matched_receipt = if maintenance {
        None
    } else if let Some(ref wanted) = cli.receipt {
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
            let target = if is_preview {
                rcpt.target.clone()
            } else {
                fetch_approval_target(profile, cli.local_endpoint.as_deref(), rcpt)?
            };
            (
                rcpt.rule_id.clone().ok_or_else(|| {
                    ApproveError::DeniedOrInvalid(format!(
                        "receipt `{}` names no rule, so there is nothing to approve",
                        rcpt.receipt_id
                    ))
                })?,
                rcpt.agent_name.clone(),
                rcpt.session_id.clone(),
                target,
                rcpt.target.clone(),
                rcpt.reason.clone(),
                action_class_label(rcpt.action_class).to_owned(),
            )
        } else {
            explicit_request_fields(cli)?
        };
    let action_class = parse_action_class(&action_class_str)?;
    let daemon_mode = match &context {
        Some(ctx) => ctx
            .rule_mode(&rule_id)
            .map_or(DaemonMode::Unlisted, DaemonMode::Listed),
        None => DaemonMode::NotAsked,
    };
    let mode_change = if cli.kind == ApprovalKind::ConfirmWidening {
        resolve_mode_change(cli.from_mode, cli.to_mode, daemon_mode)?
    } else {
        None
    };
    let target_pattern = bound_target(&rule_id, mode_change, &target_pattern)?;

    let rule_title = context
        .as_ref()
        .and_then(|ctx| ctx.rule_title(&rule_id))
        .map(str::to_owned);
    let prompt = build_prompt(&PromptInput {
        locale: cli
            .locale
            .as_deref()
            .and_then(locale_from_tag)
            .unwrap_or_else(detect_locale),
        kind: cli.kind,
        install_profile,
        managed_org,
        request_id: matched_receipt
            .as_ref()
            .map(|r| r.receipt_id.clone())
            .or_else(|| cli.receipt.clone())
            .unwrap_or_default(),
        agent_name,
        session_id,
        action_class: action_class_str,
        rule_id,
        rule_title,
        canonical_call,
        target_pattern,
        why,
        grade: cli.grade,
        mode_change,
        server_url: cli.server_url.clone(),
        deployment_fingerprint: cli.fingerprint.clone(),
    })?;

    if !is_preview && matched_receipt.is_some() && prompt.control_chars_stripped {
        return Err(ApproveError::DeniedOrInvalid(
            "Approval target contains unprintable characters".to_owned(),
        ));
    }

    #[cfg(feature = "dev")]
    if let Some(report) = dev_preview(cli, &prompt)? {
        return Ok(report);
    }

    let surface = OsApprovalSurface {
        mode: match cli.ui {
            UiModeArg::Native => SurfaceMode::Native,
            UiModeArg::Tty => SurfaceMode::Terminal,
            UiModeArg::Auto => SurfaceMode::Auto,
            #[cfg(feature = "dev")]
            UiModeArg::JsonPreview => SurfaceMode::Auto,
        },
    };
    let daemon_device_id = context.as_ref().map(|ctx| ctx.device_id.as_str());
    let env = DecisionEnv {
        profile,
        local_endpoint: cli.local_endpoint.as_deref(),
        daemon_device_id,
        daemon_receipt_digest: matched_receipt
            .as_ref()
            .map(|receipt| receipt.receipt_digest.as_str()),
    };
    execute_approval_decision(&env, &surface, &prompt, action_class)
}

/// Screenshot and JSON previews for development builds; a release build has neither.
#[cfg(feature = "dev")]
fn dev_preview(
    cli: &Cli,
    prompt: &grdr_approve::prompt::CanonicalApprovalPrompt,
) -> Result<Option<ApproveReport>, ApproveError> {
    let preview_report = |message: &str| ApproveReport {
        status: DecisionStatus::Denied,
        choice: ApprovalChoice::Deny,
        grant_id: None,
        daemon_message: Some(message.to_owned()),
        prompt: prompt.clone(),
    };
    if let Some(ref png_path) = cli.snap_native_png {
        render_native_preview_png(prompt, png_path)?;
        return Ok(Some(preview_report("native preview captured")));
    }
    if cli.ui == UiModeArg::JsonPreview {
        if let Ok(json) = serde_json::to_string_pretty(prompt) {
            println!("{json}");
        }
        return Ok(Some(preview_report("preview only")));
    }
    Ok(None)
}

fn enrol_authenticator() -> Result<ExitCode, ApproveError> {
    let limits = embedded_limits()
        .map_err(|e| ApproveError::StepUpFailed(format!("embedded limits unavailable: {e}")))?;
    let enrolment =
        enrol_platform_approver(limits.step_up_timeout_s.saturating_mul(MILLIS_PER_SECOND))?;
    let json = serde_json::to_string_pretty(&enrolment)
        .map_err(|e| ApproveError::StepUpFailed(format!("encode enrolment: {e}")))?;
    println!("{json}");
    Ok(ExitCode::SUCCESS)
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

type RequestFields = (String, String, String, String, String, String, String);

fn explicit_request_fields(cli: &Cli) -> Result<RequestFields, ApproveError> {
    let maintenance = match cli.kind {
        ApprovalKind::ConfirmRevokeGrant => {
            let id = cli
                .target_pattern
                .as_deref()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    ApproveError::DeniedOrInvalid(
                        "Specify the grant ID with --target-pattern".to_owned(),
                    )
                })?;
            Some((format!("Revoke grant {id}"), id.to_owned()))
        }
        ApprovalKind::ConfirmReload => {
            Some(("Reload local policy".to_owned(), RELOAD_TARGET.to_owned()))
        }
        _ => None,
    };
    if let Some((call, target)) = maintenance {
        return Ok((
            String::new(),
            BRAND_SHORT_NAME.to_owned(),
            String::new(),
            call,
            target,
            String::new(),
            action_class_label(ActionClass::ConfigChange).to_owned(),
        ));
    }
    validate_explicit_inputs(cli)?;
    let incomplete =
        || ApproveError::DeniedOrInvalid("incomplete explicit approval inputs".to_owned());
    let call = cli
        .canonical_call
        .clone()
        .or_else(|| cli.target_pattern.clone())
        .or_else(|| cli.server_url.clone())
        .ok_or_else(incomplete)?;
    let pattern = cli.target_pattern.clone().unwrap_or_else(|| call.clone());
    let local_origin = matches!(
        cli.kind,
        ApprovalKind::ConfirmWidening | ApprovalKind::ConfirmJoinTeam
    );
    let origin = |given: &Option<String>, local_default: &str| match given {
        Some(value) => Ok(value.clone()),
        None if local_origin => Ok(local_default.to_owned()),
        None => Err(incomplete()),
    };
    let action_class = match cli.action_class.as_deref() {
        Some(raw) => parse_action_class(raw)?,
        None if local_origin => ActionClass::ConfigChange,
        None => return Err(incomplete()),
    };
    let rule_id = match (&cli.rule_id, cli.kind) {
        (Some(id), _) => id.clone(),
        (None, ApprovalKind::ConfirmJoinTeam) => rule_id_for_class(SpecialActionClass::JoinTeam)
            .ok_or_else(incomplete)?
            .to_owned(),
        (None, _) => return Err(incomplete()),
    };
    Ok((
        rule_id,
        origin(&cli.agent, BRAND_SHORT_NAME)?,
        origin(&cli.session_id, "")?,
        call,
        pattern,
        cli.why.clone().ok_or_else(incomplete)?,
        action_class_label(action_class).to_owned(),
    ))
}

fn validate_explicit_inputs(cli: &Cli) -> Result<(), ApproveError> {
    let has_target = cli.canonical_call.is_some() || cli.target_pattern.is_some();
    let missing = match cli.kind {
        ApprovalKind::ApproveAction | ApprovalKind::RequestException => {
            cli.rule_id.is_none()
                || cli.agent.is_none()
                || cli.session_id.is_none()
                || cli.action_class.is_none()
                || cli.why.is_none()
                || !has_target
        }
        ApprovalKind::ConfirmWidening => cli.rule_id.is_none() || cli.why.is_none() || !has_target,
        ApprovalKind::ConfirmJoinTeam => {
            cli.server_url.is_none() || cli.fingerprint.is_none() || cli.why.is_none()
        }
        ApprovalKind::ConfirmRevokeGrant | ApprovalKind::ConfirmReload => false,
    };
    if missing {
        return Err(ApproveError::DeniedOrInvalid(
            "missing required explicit approval inputs outside preview mode".to_owned(),
        ));
    }
    Ok(())
}
