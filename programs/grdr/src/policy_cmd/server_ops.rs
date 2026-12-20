// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Remote server `PolicyChange` command workflows for `grdr policy --context <server>`.

use std::path::Path;
use std::process::ExitCode;

use grdr_model::PolicyPack;
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli_commands::CliModeArg;
use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all};
use crate::policy_cmd::local::{load_packs_from_draft_path, mode_from_cli, mode_str};
use crate::policy_cmd::query::usage_err;
use crate::policy_cmd::server::{ServerPolicyChangeRef, ServerPolicyClient, server_err_to_exit};
use crate::policy_cmd::verify::run_draft_vectors_if_present;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerPolicyStatusPayload {
    server_url: String,
    pack_count: usize,
    rule_count: usize,
    pending_changes: usize,
    changes: Vec<ServerPolicyChangeRef>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerPullPayload {
    server_url: String,
    pack_count: usize,
    rule_count: usize,
    written_path: Option<String>,
}

pub(crate) fn run_server_status(base_url: &str, output: &OutputFlags) -> ExitCode {
    let client = match ServerPolicyClient::new(base_url) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.status", e, output.json),
    };
    let packs = match client.list_packs() {
        Ok(p) => p,
        Err(e) => return server_err_to_exit("policy.status", e, output.json),
    };
    let changes = match client.list_policy_changes() {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.status", e, output.json),
    };
    let rule_count: usize = packs.iter().map(|p| p.rules.len()).sum();
    let pending_changes = changes
        .iter()
        .filter(|c| {
            matches!(
                c.change_state.as_str(),
                "AWAITING_APPROVAL" | "ROLLING_OUT" | "CHECKED"
            )
        })
        .count();
    let payload = ServerPolicyStatusPayload {
        server_url: client.base_url().to_owned(),
        pack_count: packs.len(),
        rule_count,
        pending_changes,
        changes,
    };
    if output.json {
        return emit_json_success(
            "policy.status",
            payload,
            Some(base_url),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Context", &payload.server_url));
    println!(
        "{}",
        term.kv(
            "Active policy",
            &format!(
                "{} pack(s), {} rule(s)",
                payload.pack_count, payload.rule_count
            )
        )
    );
    println!(
        "{}",
        term.kv("Pending changes", &payload.pending_changes.to_string())
    );
    for chg in &payload.changes {
        println!("  {} [{}] {}", chg.id, chg.change_state, chg.title);
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_server_pull(
    base_url: &str,
    out_dir: Option<&Path>,
    output: &OutputFlags,
) -> ExitCode {
    let client = match ServerPolicyClient::new(base_url) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.pull", e, output.json),
    };
    let packs = match client.list_packs() {
        Ok(p) => p,
        Err(e) => return server_err_to_exit("policy.pull", e, output.json),
    };
    let rule_count: usize = packs.iter().map(|p| p.rules.len()).sum();
    let mut written_path = None;
    if let Some(dir) = out_dir {
        if let Err(err) = ensure_safe_dir_all(dir, false) {
            return emit_io_err("policy.pull", err.to_string(), output.json);
        }
        let target = dir.join("packs.json");
        let encoded = match serde_json::to_vec_pretty(&packs) {
            Ok(b) => b,
            Err(e) => return emit_io_err("policy.pull", e.to_string(), output.json),
        };
        if let Err(err) = atomic_write_bytes(&target, &encoded, false) {
            return emit_io_err("policy.pull", err.to_string(), output.json);
        }
        written_path = Some(target.display().to_string());
    }
    let payload = ServerPullPayload {
        server_url: client.base_url().to_owned(),
        pack_count: packs.len(),
        rule_count,
        written_path,
    };
    if output.json {
        return emit_json_success(
            "policy.pull",
            payload,
            Some(base_url),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!(
        "{}",
        term.kv(
            "Pulled",
            &format!(
                "{} pack(s), {} rule(s) from {}",
                payload.pack_count, payload.rule_count, payload.server_url
            )
        )
    );
    if let Some(ref p) = payload.written_path {
        println!("{}", term.kv("Saved to", p));
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(super) fn replace_pack_operations(packs: &[PolicyPack]) -> Value {
    Value::Array(
        packs
            .iter()
            .map(
                |pack| json!({ "kind": "replace_pack_rules", "pack_id": pack.id, "packs": [pack] }),
            )
            .collect(),
    )
}

pub(crate) fn apply_on_server(
    base_url: &str,
    draft: Option<&Path>,
    target: Option<&str>,
    reason: &str,
    caller_is_agent: bool,
    output: &OutputFlags,
) -> ExitCode {
    let (title, source_ref, ops) = if let Some(dir) = draft {
        let loaded = match load_packs_from_draft_path(dir) {
            Ok(l) => l,
            Err(e) => return usage_err("policy.apply", e, output.json),
        };
        if let Err(exit) = run_draft_vectors_if_present(dir, output.json) {
            return exit;
        }
        let packs: Vec<PolicyPack> = loaded.into_iter().map(|l| l.pack).collect();
        let pack_id = packs
            .first()
            .map_or_else(|| "local-draft".to_owned(), |p| p.id.clone());
        (
            format!("Apply draft {pack_id}"),
            dir.display().to_string(),
            replace_pack_operations(&packs),
        )
    } else if let Some(t) = target {
        if let Some((rule_id, mode_raw)) = t.split_once('=')
            && let Some(cli_mode) = parse_cli_mode(mode_raw)
        {
            let m = mode_str(mode_from_cli(cli_mode));
            (
                format!("Set {rule_id} mode to {m}"),
                t.to_owned(),
                json!([{ "kind": "update_rule_mode", "rule_id": rule_id, "mode": m }]),
            )
        } else {
            return usage_err(
                "policy.apply",
                "server policy apply expects --target <rule=mode>".to_owned(),
                output.json,
            );
        }
    } else {
        return usage_err(
            "policy.apply",
            "server policy apply requires --draft <dir> or --target <rule=mode>".to_owned(),
            output.json,
        );
    };
    submit_server_policy_change(
        "policy.apply",
        base_url,
        &title,
        reason,
        &source_ref,
        ops,
        caller_is_agent,
        output,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn submit_server_policy_change(
    cmd: &str,
    base_url: &str,
    title: &str,
    reason: &str,
    source_ref: &str,
    operations: Value,
    caller_is_agent: bool,
    output: &OutputFlags,
) -> ExitCode {
    let client = match ServerPolicyClient::new(base_url) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit(cmd, e, output.json),
    };
    let proposer_kind = if caller_is_agent {
        "agent_session"
    } else {
        "human"
    };
    let created =
        match client.create_policy_change(title, reason, source_ref, proposer_kind, operations) {
            Ok(c) => c,
            Err(e) => return server_err_to_exit(cmd, e, output.json),
        };
    if caller_is_agent {
        return emit_server_change(
            cmd,
            base_url,
            created,
            ExitStatusCode::ProposalCreated,
            output,
        );
    }
    let checked = match client.check_policy_change(&created.id) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit(cmd, e, output.json),
    };
    if checked.change_state == "FAILED" {
        return emit_server_change(
            cmd,
            base_url,
            checked,
            ExitStatusCode::NegativeAnswer,
            output,
        );
    }
    let applied = match client.apply_policy_change(&created.id) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit(cmd, e, output.json),
    };
    let exit = if applied.change_state == "AWAITING_APPROVAL" || applied.requires_human_approval {
        ExitStatusCode::ProposalCreated
    } else {
        ExitStatusCode::Success
    };
    emit_server_change(cmd, base_url, applied, exit, output)
}

pub(crate) fn run_server_undo(base_url: &str, output: &OutputFlags) -> ExitCode {
    let client = match ServerPolicyClient::new(base_url) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.undo", e, output.json),
    };
    let changes = match client.list_policy_changes() {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.undo", e, output.json),
    };
    let Some(active) = changes.iter().rev().find(|c| {
        matches!(
            c.change_state.as_str(),
            "ROLLING_OUT" | "AWAITING_APPROVAL" | "CHECKED" | "DRAFT"
        )
    }) else {
        return emit_cli_err(
            "policy.undo",
            CliErrorDetail {
                code: "GRDR-CLI-0002",
                reason: "NO_ACTIVE_CHANGE",
                class: "NOT_FOUND",
                message: "no active server PolicyChange found to cancel or undo".to_owned(),
                message_id: "NO_ACTIVE_CHANGE",
                fix: "Run `grdr policy status --context server` to inspect PolicyChange records.",
            },
            ExitStatusCode::NegativeAnswer,
            output.json,
        );
    };
    let cancelled = match client.cancel_policy_change(&active.id) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.undo", e, output.json),
    };
    if !output.json {
        eprintln!(
            "Note: server undo cancels pending/rolling-out changes only; already-applied changes require a new PolicyChange."
        );
    }
    emit_server_change(
        "policy.undo",
        base_url,
        cancelled,
        ExitStatusCode::Success,
        output,
    )
}

pub(super) fn emit_server_change(
    cmd: &str,
    base_url: &str,
    change: ServerPolicyChangeRef,
    exit: ExitStatusCode,
    output: &OutputFlags,
) -> ExitCode {
    if output.json {
        return emit_json_success(cmd, change, Some(base_url), exit);
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("PolicyChange", &change.id));
    println!("{}", term.kv("State", &change.change_state));
    println!("{}", term.kv("Title", &change.title));
    exit.into_exit_code()
}

fn emit_io_err(cmd: &str, message: String, json: bool) -> ExitCode {
    emit_cli_err(
        cmd,
        CliErrorDetail {
            code: "GRDR-CLI-0004",
            reason: "PULL_WRITE_FAILED",
            class: "IO",
            message,
            message_id: "PULL_WRITE_FAILED",
            fix: "Use a writable non-symlink output directory.",
        },
        ExitStatusCode::NegativeAnswer,
        json,
    )
}

pub(crate) fn parse_cli_mode(raw: &str) -> Option<CliModeArg> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Some(CliModeArg::Off),
        "watch" => Some(CliModeArg::Watch),
        "ask" => Some(CliModeArg::Ask),
        "block" => Some(CliModeArg::Block),
        _ => None,
    }
}
