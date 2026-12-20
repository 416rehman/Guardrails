// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Local policy revision mutations (`set-mode`, `apply`, `undo`) with daemon step-up retry.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_core::policy::run_pack_vectors_dir;
use grdr_model::PolicyPack;
use grdr_store_local::policy_revisions::{
    LocalPolicyMutationResult, PolicyRevisionOrigin, compute_local_packs_hash,
    decode_policy_mutation_json, encode_pack_list_json, merge_local_policy_packs,
};
use grdr_wire::messages::{
    ApplyPolicyDraftFrame, LocalCommandKind, RuleModeAppliedFrame, SetRuleModeFrame,
    UndoPolicyFrame,
};
use serde::Serialize;
use serde_json::json;

use crate::caller::{Caller, detect_caller};
use crate::check::handle_proposal_command;
use crate::cli_commands::CliModeArg;
use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::{confirm_mode_widening_or_deny, emit_cli_err};
use crate::cli_term::{ExitStatusCode, spawn_sibling_widening_prompt};
use crate::policy_cmd::local::{
    DaemonPolicyError, PolicyTargetContext, daemon_err_to_exit, fetch_local_policy_rules,
    fetch_local_policy_status, load_packs_from_draft_path, mode_from_cli, mode_str,
    resolve_policy_context, send_local_policy_ipc,
};
use crate::policy_cmd::query::usage_err;
use crate::policy_cmd::server_ops::{
    apply_on_server, parse_cli_mode, run_server_undo, submit_server_policy_change,
};

const UNDO_RULE_ID: &str = "policy.undo";
const APPLY_RULE_ID: &str = "policy.apply";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SetModePayload {
    rule: String,
    mode: CliModeArg,
    effective_mode: String,
    revision: u64,
    applied: bool,
}

pub(crate) fn run_set_mode(
    rule: String,
    mode: CliModeArg,
    reason: String,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => return usage_err("policy.set_mode", msg, output.json),
    };
    let mode_label = mode_str(mode_from_cli(mode));
    if let PolicyTargetContext::Server { base_url } = &context {
        let ops = json!([{ "kind": "update_rule_mode", "rule_id": rule, "mode": mode_label }]);
        return submit_server_policy_change(
            "policy.set_mode",
            base_url,
            &format!("Set rule {rule} to {mode_label}"),
            &reason,
            &rule,
            ops,
            false,
            &output,
        );
    }

    let req_payload = SetRuleModeFrame::request_payload(&rule, mode_label);
    let resp = match send_local_policy_ipc(LocalCommandKind::SetRuleMode, "", req_payload.clone()) {
        Ok(r) => r,
        Err(DaemonPolicyError::Refused { code, message })
            if is_widening_refusal(&code, &message) =>
        {
            let why = if reason.trim().is_empty() {
                format!("Weaken rule {rule} to {mode_label}")
            } else {
                reason.clone()
            };
            if let Err(exit) = confirm_mode_widening_or_deny(
                "policy.set_mode",
                &rule,
                "current",
                mode_label,
                &why,
                output.json,
            ) {
                return exit;
            }
            match send_local_policy_ipc(LocalCommandKind::SetRuleMode, "", req_payload) {
                Ok(r) => r,
                Err(e) => return daemon_err_to_exit("policy.set_mode", e, &context, output.json),
            }
        }
        Err(err) => return daemon_err_to_exit("policy.set_mode", err, &context, output.json),
    };

    let applied = match RuleModeAppliedFrame::confirm(&resp, &rule, mode_label) {
        Ok(a) => a,
        Err(msg) => {
            return daemon_err_to_exit(
                "policy.set_mode",
                DaemonPolicyError::Refused {
                    code: "GRDR-DAEM-0004".to_owned(),
                    message: msg,
                },
                &context,
                output.json,
            );
        }
    };
    let payload = SetModePayload {
        rule: applied.rule_id,
        mode,
        effective_mode: applied.effective_mode,
        revision: applied.revision,
        applied: true,
    };
    if output.json {
        return emit_json_success(
            "policy.set_mode",
            payload,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    println!(
        "Updated rule {} -> {} (revision {})",
        payload.rule, payload.effective_mode, payload.revision
    );
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_undo(
    to_revision: Option<u64>,
    reason: String,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => return usage_err("policy.undo", msg, output.json),
    };
    if let PolicyTargetContext::Server { base_url } = &context {
        return run_server_undo(base_url, &output);
    }
    let requested = to_revision.unwrap_or(0);
    let payload_bytes = UndoPolicyFrame::request_payload(requested);
    let resp = match send_local_policy_ipc(LocalCommandKind::UndoPolicy, "", payload_bytes.clone())
    {
        Ok(r) => r,
        Err(DaemonPolicyError::Refused { code, message })
            if is_widening_refusal(&code, &message) =>
        {
            let target_rev = resolve_undo_target_rev(requested);
            let target_pat = UndoPolicyFrame::approval_target(target_rev);
            let why = if reason.trim().is_empty() {
                format!("Roll back local policy to revision {target_rev}")
            } else {
                reason.clone()
            };
            if let Err(exit) = confirm_target_step_up(
                "policy.undo",
                UNDO_RULE_ID,
                "policy undo",
                &target_pat,
                &why,
                output.json,
            ) {
                return exit;
            }
            match send_local_policy_ipc(LocalCommandKind::UndoPolicy, "", payload_bytes) {
                Ok(r) => r,
                Err(e) => return daemon_err_to_exit("policy.undo", e, &context, output.json),
            }
        }
        Err(err) => return daemon_err_to_exit("policy.undo", err, &context, output.json),
    };

    let result: LocalPolicyMutationResult = match decode_policy_mutation_json(&resp.payload) {
        Ok(r) => r,
        Err(e) => {
            return daemon_err_to_exit(
                "policy.undo",
                DaemonPolicyError::Failed(format!("invalid undo response: {e}")),
                &context,
                output.json,
            );
        }
    };
    if output.json {
        return emit_json_success(
            "policy.undo",
            result,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let restored = match result.origin {
        PolicyRevisionOrigin::Rollback { to_revision, .. } => to_revision,
        _ => result.previous_revision,
    };
    println!(
        "Rolled back {} policy to revision {} as revision {} ({})",
        result.layer, restored, result.revision, result.effective_hash
    );
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_apply(
    draft: Option<PathBuf>,
    target: Option<String>,
    reason: String,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => return usage_err("policy.apply", msg, output.json),
    };
    let caller_is_agent = detect_caller() == Caller::Agent;

    if let PolicyTargetContext::Server { base_url } = &context {
        return apply_on_server(
            base_url,
            draft.as_deref(),
            target.as_deref(),
            &reason,
            caller_is_agent,
            &output,
        );
    }

    if caller_is_agent {
        let target_label = draft
            .as_ref()
            .map(|p| p.display().to_string())
            .or(target)
            .unwrap_or_else(|| ".".to_owned());
        return handle_proposal_command("policy apply", &target_label, &reason, output.json);
    }

    if let Some(ref draft_dir) = draft {
        return apply_local_draft(draft_dir, &reason, &context, &output);
    }
    if let Some(ref target_val) = target {
        if let Some((rule_id, mode_raw)) = target_val.split_once('=')
            && let Some(cli_mode) = parse_cli_mode(mode_raw)
        {
            return run_set_mode(rule_id.to_owned(), cli_mode, reason, context_arg, output);
        }
        let as_path = Path::new(target_val);
        if as_path.is_dir() && as_path.join("pack.toml").is_file() {
            return apply_local_draft(as_path, &reason, &context, &output);
        }
        return handle_proposal_command("policy apply", target_val, &reason, output.json);
    }
    let cwd = Path::new(".");
    if cwd.join("pack.toml").is_file() {
        return apply_local_draft(cwd, &reason, &context, &output);
    }
    usage_err(
        "policy.apply",
        "policy apply requires --draft <dir> or --target <target>".to_owned(),
        output.json,
    )
}

fn apply_local_draft(
    draft_dir: &Path,
    reason: &str,
    context: &PolicyTargetContext,
    output: &OutputFlags,
) -> ExitCode {
    let loaded = match load_packs_from_draft_path(draft_dir) {
        Ok(l) => l,
        Err(err) => return emit_validation_err("DRAFT_INVALID", err, output.json),
    };
    if draft_has_vector_tests(draft_dir) {
        match run_pack_vectors_dir(draft_dir) {
            Ok(report) if !report.all_passed() => {
                return emit_validation_err(
                    "VECTORS_FAILED",
                    format!(
                        "draft pack `{}` failed {}/{} test vectors",
                        report.pack_id, report.failed, report.total
                    ),
                    output.json,
                );
            }
            Err(err) => return emit_validation_err("VECTORS_ERROR", err.to_string(), output.json),
            Ok(_) => {}
        }
    }

    let packs: Vec<PolicyPack> = loaded.into_iter().map(|l| l.pack).collect();
    let packs_json = match encode_pack_list_json(&packs) {
        Ok(b) => b,
        Err(e) => return usage_err("policy.apply", e.to_string(), output.json),
    };
    let req_payload = ApplyPolicyDraftFrame::request_payload(reason, packs_json);
    let resp =
        match send_local_policy_ipc(LocalCommandKind::ApplyPolicyDraft, "", req_payload.clone()) {
            Ok(r) => r,
            Err(DaemonPolicyError::Refused { code, message })
                if is_widening_refusal(&code, &message) =>
            {
                let current = match fetch_local_policy_rules() {
                    Ok(current) => current,
                    Err(err) => {
                        return daemon_err_to_exit("policy.apply", err, context, output.json);
                    }
                };
                let hash =
                    compute_local_packs_hash(&merge_local_policy_packs(current.packs, packs));
                let target_pat = ApplyPolicyDraftFrame::approval_target(&hash);
                let why = if reason.trim().is_empty() {
                    format!("Apply widening policy draft from {}", draft_dir.display())
                } else {
                    reason.to_owned()
                };
                if let Err(exit) = confirm_target_step_up(
                    "policy.apply",
                    APPLY_RULE_ID,
                    "policy apply",
                    &target_pat,
                    &why,
                    output.json,
                ) {
                    return exit;
                }
                match send_local_policy_ipc(LocalCommandKind::ApplyPolicyDraft, "", req_payload) {
                    Ok(r) => r,
                    Err(e) => return daemon_err_to_exit("policy.apply", e, context, output.json),
                }
            }
            Err(err) => return daemon_err_to_exit("policy.apply", err, context, output.json),
        };

    let result = match decode_policy_mutation_json(&resp.payload) {
        Ok(r) => r,
        Err(e) => {
            return daemon_err_to_exit(
                "policy.apply",
                DaemonPolicyError::Failed(format!("invalid apply response: {e}")),
                context,
                output.json,
            );
        }
    };
    if output.json {
        return emit_json_success(
            "policy.apply",
            result,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    println!(
        "Applied draft to {} layer as revision {} ({})",
        result.layer, result.revision, result.effective_hash
    );
    ExitStatusCode::Success.into_exit_code()
}

fn draft_has_vector_tests(draft_dir: &Path) -> bool {
    let tests_dir = draft_dir.join("tests");
    let Ok(entries) = std::fs::read_dir(&tests_dir) else {
        return false;
    };
    entries.flatten().any(|ent| {
        ent.path()
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yaml" || e == "yml")
    })
}

fn confirm_target_step_up(
    cmd: &str,
    rule_id: &str,
    canonical_call: &str,
    target_pattern: &str,
    why: &str,
    json: bool,
) -> Result<(), ExitCode> {
    let extra = ["--target-pattern".to_owned(), target_pattern.to_owned()];
    match spawn_sibling_widening_prompt(rule_id, canonical_call, why, &extra) {
        Ok(true) => Ok(()),
        Ok(false) => Err(emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0001",
                reason: "CONFIRMATION_DENIED",
                class: "DENIED",
                message: format!("Step-up confirmation denied for {rule_id}"),
                message_id: "CONFIRMATION_DENIED",
                fix: "Approve the step-up prompt to apply a widening change.",
            },
            ExitStatusCode::Refused,
            json,
        )),
        Err(err) => Err(emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0005",
                reason: "APPROVAL_SURFACE_UNAVAILABLE",
                class: "UNAVAILABLE",
                message: err,
                message_id: "APPROVAL_SURFACE_UNAVAILABLE",
                fix: "Ensure grdr-approve is installed alongside grdr.",
            },
            ExitStatusCode::Refused,
            json,
        )),
    }
}

fn resolve_undo_target_rev(requested: u64) -> u64 {
    if requested > 0 {
        return requested;
    }
    fetch_local_policy_status()
        .ok()
        .and_then(|s| s.revisions.iter().rev().nth(1).map(|r| r.revision))
        .unwrap_or(1)
}

fn is_widening_refusal(code: &str, message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    code == "GRDR-DAEM-0004"
        && (lower.contains("widening") || lower.contains("step-up") || lower.contains("grant"))
}

fn emit_validation_err(reason: &'static str, message: String, json: bool) -> ExitCode {
    emit_cli_err(
        "policy.apply",
        CliErrorDetail {
            code: "GRDR-CLI-0004",
            reason,
            class: "VALIDATION",
            message,
            message_id: reason,
            fix: "Run `grdr policy check` and `grdr policy test` before applying.",
        },
        ExitStatusCode::NegativeAnswer,
        json,
    )
}
