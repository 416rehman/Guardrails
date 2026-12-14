// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Operator CLI subcommands for inspecting and controlling signed endpoint updates (`grdr update`).

use std::process::ExitCode;

use clap::Args;
use grdr_model::UpdateAuthority;
use grdr_wire::messages::{EndpointServiceKind, LocalCommandKind};
use grdr_wire::peer_auth::Profile;
use grdr_wire::update_ipc::{UpdateActionRequest, UpdateActionResult, UpdateStatusSnapshot};

use crate::ProfileArg;
use crate::brand::{IpcCallError, ipc_budget_ms, resolve_endpoint_override};
use crate::check::{active_default_profile, daemon_refusal_exit_code, resolve_requested_profile};
use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::status::query_local_command;

const UPDATE_ACTION_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, Args)]
pub struct UpdateControlArgs {
    #[arg(long, default_value_t = false)]
    pub json: bool,

    #[arg(long, default_value_t = false)]
    pub plain: bool,

    #[arg(long, value_enum)]
    pub profile: Option<ProfileArg>,

    #[arg(long, env = "GRDR_LOCAL_ENDPOINT")]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct UpdateApplyArgs {
    /// Target version to verify and stage (informational when source is fixed).
    #[arg(long)]
    pub version: Option<String>,

    /// Override update source URL or local directory path.
    #[arg(long)]
    pub source: Option<String>,

    /// Verify and plan without staging or scheduling a swap.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    #[command(flatten)]
    pub control: UpdateControlArgs,
}

#[derive(Debug, Clone, Args)]
pub struct UpdateReasonArgs {
    /// Operator reason recorded in the slot journal and fleet report.
    #[arg(long)]
    pub reason: Option<String>,

    #[command(flatten)]
    pub control: UpdateControlArgs,
}

#[derive(Debug, Clone, Args)]
pub struct UpdatePinArgs {
    /// Release version to pin (for example `0.2.0`), or omit with `--clear`.
    #[arg(value_name = "VERSION")]
    pub version: Option<String>,

    /// Clear any active version pin.
    #[arg(long, default_value_t = false)]
    pub clear: bool,

    #[command(flatten)]
    pub control: UpdateControlArgs,
}

pub fn handle_update_status(args: &UpdateControlArgs) -> ExitCode {
    let resp = match call_update_ipc(
        "status",
        LocalCommandKind::UpdateStatus,
        &UpdateActionRequest::default(),
        args,
    ) {
        Ok(resp) => resp,
        Err(code) => return code,
    };
    let action: UpdateActionResult = match serde_json::from_slice(&resp) {
        Ok(v) => v,
        Err(err) => return decode_fail("status", &err.to_string(), args.json),
    };
    let snap = action.status;
    if args.json {
        return emit_json_success("update.status", &snap, None, ExitStatusCode::Success);
    }
    print_status_human(&snap, args.plain);
    ExitCode::SUCCESS
}

pub fn handle_update_check(args: &UpdateControlArgs) -> ExitCode {
    run_update_action(
        "check",
        LocalCommandKind::UpdateCheck,
        &UpdateActionRequest::default(),
        args,
    )
}

pub fn handle_update_apply(args: &UpdateApplyArgs) -> ExitCode {
    let req = UpdateActionRequest {
        version: args.version.clone(),
        reason: None,
        source: args.source.clone(),
        dry_run: args.dry_run,
    };
    run_update_action("apply", LocalCommandKind::UpdateApply, &req, &args.control)
}

pub fn handle_update_rollback(args: &UpdateReasonArgs) -> ExitCode {
    let req = UpdateActionRequest {
        version: None,
        reason: args.reason.clone(),
        source: None,
        dry_run: false,
    };
    run_update_action(
        "rollback",
        LocalCommandKind::UpdateRollback,
        &req,
        &args.control,
    )
}

pub fn handle_update_pause(args: &UpdateReasonArgs) -> ExitCode {
    let req = UpdateActionRequest {
        version: None,
        reason: args.reason.clone(),
        source: None,
        dry_run: false,
    };
    run_update_action("pause", LocalCommandKind::UpdatePause, &req, &args.control)
}

pub fn handle_update_resume(args: &UpdateControlArgs) -> ExitCode {
    run_update_action(
        "resume",
        LocalCommandKind::UpdateResume,
        &UpdateActionRequest::default(),
        args,
    )
}

pub fn handle_update_pin(args: &UpdatePinArgs) -> ExitCode {
    let target_version = if args.clear {
        None
    } else {
        match args
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some("none") => None,
            Some(ver) => Some(ver.to_owned()),
            None => {
                return emit_update_err(
                    "pin",
                    args.control.json,
                    "GRDR-CLI-0006",
                    "missing_version",
                    "usage",
                    "pass a target <VERSION> or `--clear` to unpin updates".to_owned(),
                    "cli.update.pin.usage",
                    "Run `grdr update pin <VERSION>` or `grdr update pin --clear`.",
                    ExitStatusCode::Usage,
                );
            }
        }
    };
    let req = UpdateActionRequest {
        version: target_version,
        reason: None,
        source: None,
        dry_run: false,
    };
    run_update_action("pin", LocalCommandKind::UpdatePin, &req, &args.control)
}

fn run_update_action(
    verb: &str,
    kind: LocalCommandKind,
    req: &UpdateActionRequest,
    control: &UpdateControlArgs,
) -> ExitCode {
    let bytes = match call_update_ipc(verb, kind, req, control) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    let action: UpdateActionResult = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(err) => return decode_fail(verb, &err.to_string(), control.json),
    };
    if control.json {
        return emit_json_success(
            &format!("update.{verb}"),
            &action,
            None,
            ExitStatusCode::Success,
        );
    }
    print_status_human(&action.status, control.plain);
    if action.handover_scheduled {
        println!("Handover scheduled: the daemon will switch slots cleanly.");
    }
    if let Some(ref rep) = action.report {
        println!(
            "Report {}: {} -> {} ({:?})",
            rep.report_id, rep.from_version, rep.target_version, rep.outcome
        );
    }
    ExitCode::SUCCESS
}

fn call_update_ipc(
    verb: &str,
    kind: LocalCommandKind,
    req: &UpdateActionRequest,
    control: &UpdateControlArgs,
) -> Result<Vec<u8>, ExitCode> {
    let profile = resolve_ipc_profile(control.profile).map_err(|msg| {
        emit_update_err(
            verb,
            control.json,
            "GRDR-CLI-0006",
            "invalid_profile",
            "usage",
            msg,
            "cli.update.profile",
            "Use `--profile user` or `--profile protected` matching the host install.",
            ExitStatusCode::Usage,
        )
    })?;
    let sanitized = resolve_endpoint_override(
        EndpointServiceKind::Local,
        profile,
        control.endpoint.as_deref(),
    )
    .map_err(|err| {
        let code = err.exit_status();
        emit_update_err(
            verb,
            control.json,
            "GRDR-CLI-0005",
            "invalid_endpoint",
            "usage",
            err.into_message(),
            "cli.update.endpoint",
            "Pass a valid local daemon endpoint via `--endpoint`.",
            code,
        )
    })?;
    let payload = if kind == LocalCommandKind::UpdateStatus {
        Vec::new()
    } else {
        serde_json::to_vec(req).map_err(|e| decode_fail(verb, &e.to_string(), control.json))?
    };
    let (_, budget_ms) = ipc_budget_ms().map_err(|e| decode_fail(verb, &e, control.json))?;
    let timeout_ms = match kind {
        LocalCommandKind::UpdateCheck
        | LocalCommandKind::UpdateApply
        | LocalCommandKind::UpdateRollback => budget_ms.max(UPDATE_ACTION_TIMEOUT_MS),
        _ => budget_ms,
    };
    match query_local_command(kind, "", payload, profile, sanitized.as_deref(), timeout_ms) {
        Ok(resp) if resp.ok => Ok(resp.payload),
        Ok(resp) if control.json => Err(emit_update_err(
            verb,
            true,
            "GRDR-CLI-0005",
            "daemon_refused",
            "refused",
            format!("{}: {}", resp.error_code, resp.message),
            "cli.update.refused",
            "Inspect `grdr doctor --section updates` or daemon logs for details.",
            ExitStatusCode::NegativeAnswer,
        )),
        Ok(resp) => {
            eprintln!(
                "GRDR-CLI-0005: `grdr update {verb}` refused ({}): {}",
                resp.error_code, resp.message
            );
            Err(daemon_refusal_exit_code(&resp))
        }
        Err(err) => {
            let status = match &err {
                IpcCallError::Unreachable(_) => ExitStatusCode::Unreachable,
                _ => err.exit_status(),
            };
            Err(emit_update_err(
                verb,
                control.json,
                "GRDR-CLI-0005",
                "ipc_error",
                "transport",
                err.into_message(),
                "cli.update.ipc",
                "Ensure `grdr-daemon` is running and reachable on the local socket.",
                status,
            ))
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "centralizes CLI JSON and human stderr error formatting"
)]
fn emit_update_err(
    verb: &str,
    json: bool,
    code: &'static str,
    reason: &'static str,
    class: &'static str,
    message: String,
    message_id: &'static str,
    fix: &'static str,
    exit_status: ExitStatusCode,
) -> ExitCode {
    if json {
        return emit_json_error(
            &format!("update.{verb}"),
            CliErrorDetail {
                code,
                reason,
                class,
                message,
                message_id,
                fix,
            },
            None,
            exit_status,
        );
    }
    eprintln!("{code}: `grdr update {verb}`: {message}");
    exit_status.into_exit_code()
}

fn resolve_ipc_profile(profile: Option<ProfileArg>) -> Result<Profile, String> {
    let mapped = profile.map(|p| match p {
        ProfileArg::User => Profile::User,
        ProfileArg::Protected => Profile::Protected,
    });
    resolve_requested_profile(mapped, active_default_profile()).map_err(|e| e.to_string())
}

fn decode_fail(verb: &str, detail: &str, json: bool) -> ExitCode {
    emit_update_err(
        verb,
        json,
        "GRDR-CLI-0004",
        "decode_failed",
        "codec",
        detail.to_owned(),
        "cli.update.decode",
        "Check `grdr` and `grdr-daemon` versions match (`grdr version`).",
        ExitStatusCode::NegativeAnswer,
    )
}

pub(crate) fn format_status_lines(snap: &UpdateStatusSnapshot, plain: bool) -> Vec<String> {
    let term = TermKit::new(plain);
    let authority = match snap.authority {
        UpdateAuthority::SelfManaged => "self",
        UpdateAuthority::Managed => "managed",
        UpdateAuthority::Image => "image",
    };
    let slot = snap.active_slot.as_deref().unwrap_or("-");
    let active_ver = snap
        .active_version
        .as_deref()
        .unwrap_or(&snap.installed_version);
    let prev = match (&snap.previous_slot, &snap.previous_version) {
        (Some(s), Some(v)) => format!("{s} ({v})"),
        (Some(s), None) => s.clone(),
        _ => "-".to_owned(),
    };
    let mut lines = vec![
        term.kv("Authority", authority),
        term.kv("Installed version", &snap.installed_version),
        term.kv(
            "Active slot",
            &format!(
                "{slot} (version {active_ver}, gen {})",
                snap.active_generation
            ),
        ),
        term.kv("Previous slot", &prev),
        term.kv(
            "Channel",
            if snap.channel.is_empty() {
                "-"
            } else {
                &snap.channel
            },
        ),
        term.kv(
            "Paused",
            if snap.paused {
                snap.pause_reason.as_deref().unwrap_or("yes")
            } else {
                "no"
            },
        ),
    ];
    if let Some(ref pin) = snap.pinned_version {
        lines.push(term.kv("Pinned version", pin));
    }
    if let Some(ref avail) = snap.available_version {
        lines.push(term.kv("Available version", avail));
    }
    if snap.pending_commit {
        lines.push(term.kv(
            "Pending commit",
            &format!("yes (healthy {} ms)", snap.accumulated_healthy_ms),
        ));
    }
    if let Some(ref last) = snap.last_result {
        let checked = snap.last_check_at.as_deref().unwrap_or("-");
        lines.push(term.kv("Last result", &format!("{last} (at {checked})")));
    }
    lines
}

fn print_status_human(snap: &UpdateStatusSnapshot, plain: bool) {
    println!("{} endpoint updates", crate::brand::brand_short_name());
    for line in format_status_lines(snap, plain) {
        println!("{line}");
    }
    if let Some(ref reason) = snap.missing_root_reason {
        eprintln!(
            "WARNING: {reason}. Signed update verification cannot run until `project-root.json` is installed."
        );
    }
}

pub(crate) fn print_daemon_update_summary(details: &serde_json::Value) {
    let update_snap: Option<UpdateStatusSnapshot> = details
        .get("update_status")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let authority_label = update_snap
        .as_ref()
        .map(|s| match s.authority {
            UpdateAuthority::SelfManaged => "self",
            UpdateAuthority::Managed => "managed",
            UpdateAuthority::Image => "image",
        })
        .or_else(|| details.get("update_authority").and_then(|v| v.as_str()))
        .unwrap_or("unknown");
    if let Some(ref snap) = update_snap {
        let slot = snap.active_slot.as_deref().unwrap_or("-");
        let ver = snap
            .active_version
            .as_deref()
            .unwrap_or(snap.installed_version.as_str());
        let prev = snap.previous_slot.as_deref().unwrap_or("-");
        let ch = if snap.channel.is_empty() {
            "-"
        } else {
            snap.channel.as_str()
        };
        let pin = snap.pinned_version.as_deref().unwrap_or("-");
        println!(
            "Updates: authority={authority_label} | version={ver} | slot={slot} (gen {}) | prev={prev} | channel={ch} | pin={pin} | paused={}",
            snap.active_generation, snap.paused
        );
    } else {
        println!("Updates: authority={authority_label}");
    }
    let missing_root = details
        .get("update_missing_root_reason")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| update_snap.and_then(|s| s.missing_root_reason));
    if let Some(reason) = missing_root {
        eprintln!(
            "WARNING: {reason}. Self-update verification cannot run until `project-root.json` is installed."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestHarness {
        #[command(subcommand)]
        cmd: crate::airgap::airgap_site_cmd::UpdateCommand,
    }

    #[test]
    fn parses_all_update_subcommands_and_pin_clear() {
        let cmds = [
            vec!["update", "status", "--json"],
            vec!["update", "check", "--plain"],
            vec!["update", "apply", "--dry-run", "--version", "0.2.0"],
            vec!["update", "rollback", "--reason", "regression"],
            vec!["update", "pause", "--reason", "freeze"],
            vec!["update", "resume"],
            vec!["update", "pin", "0.2.0"],
            vec!["update", "pin", "--clear"],
        ];
        for argv in cmds {
            assert!(
                TestHarness::try_parse_from(argv.clone()).is_ok(),
                "failed parsing {argv:?}"
            );
        }
    }

    #[test]
    fn status_formatting_includes_slot_and_pause_state() {
        let snap = UpdateStatusSnapshot {
            installed_version: "0.1.0".into(),
            authority: UpdateAuthority::SelfManaged,
            active_slot: Some("slot-a".into()),
            active_version: Some("0.1.0".into()),
            active_generation: 2,
            previous_slot: Some("slot-b".into()),
            previous_version: Some("0.0.9".into()),
            channel: "stable".into(),
            paused: true,
            pause_reason: Some("maintenance".into()),
            ..Default::default()
        };
        let rendered = format_status_lines(&snap, true).join("\n");
        assert!(rendered.contains("self"));
        assert!(rendered.contains("slot-a"));
        assert!(rendered.contains("maintenance"));
    }
}
