// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Local and server policy inspection/sync commands: `status`, `list`, and `pull`.

use std::path::PathBuf;
use std::process::ExitCode;

use grdr_core::policy::essentials_pack;
use grdr_model::{InstallProfile, Mode, PolicyPack};
use grdr_wire::messages::LocalCommandKind;
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit, detect_install_profile};
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all};
use crate::policy_cmd::local::{
    DaemonPolicyError, PolicyTargetContext, daemon_err_to_exit, fetch_local_policy_rules,
    fetch_local_policy_status, mode_str, resolve_policy_context, send_local_policy_ipc,
};
use crate::policy_cmd::server::{ServerPolicyClient, server_err_to_exit};
use crate::policy_cmd::server_ops::{run_server_pull, run_server_status};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyRuleRow {
    pack_id: String,
    rule_id: String,
    title: String,
    mode: Mode,
    locked: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyListPayload {
    source: String,
    rule_count: usize,
    rules: Vec<PolicyRuleRow>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalPullPayload {
    layer: String,
    current_revision: u64,
    effective_hash: String,
    pack_count: usize,
    written_path: Option<String>,
}

pub(crate) fn run_status(context_arg: Option<String>, output: OutputFlags) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => return usage_err("policy.status", msg, output.json),
    };
    if let PolicyTargetContext::Server { base_url } = &context {
        return run_server_status(base_url, &output);
    }
    let snapshot = match fetch_local_policy_status() {
        Ok(s) => s,
        Err(err) => return daemon_err_to_exit("policy.status", err, &context, output.json),
    };
    if output.json {
        return emit_json_success(
            "policy.status",
            snapshot,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Layer", &snapshot.layer));
    println!(
        "{}",
        term.kv("Current revision", &snapshot.current_revision.to_string())
    );
    println!(
        "{}",
        term.kv("New revisions", &snapshot.new_revisions.to_string())
    );
    println!("{}", term.kv("Effective hash", &snapshot.effective_hash));
    println!(
        "{}",
        term.kv(
            "Active policy",
            &format!(
                "{} pack(s), {} rule(s)",
                snapshot.pack_count, snapshot.rule_count
            )
        )
    );
    for rev in &snapshot.revisions {
        println!(
            "  r{} [{:?}] {} ({})",
            rev.revision, rev.origin, rev.summary, rev.effective_hash
        );
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_list(
    pack_filter: Option<String>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => return usage_err("policy.list", msg, output.json),
    };
    let (source, mut rows) = match &context {
        PolicyTargetContext::Server { base_url } => {
            let client = match ServerPolicyClient::new(base_url) {
                Ok(c) => c,
                Err(e) => return server_err_to_exit("policy.list", e, output.json),
            };
            let packs = match client.list_packs() {
                Ok(p) => p,
                Err(e) => return server_err_to_exit("policy.list", e, output.json),
            };
            (base_url.clone(), rows_from_packs(&packs))
        }
        PolicyTargetContext::Local => match fetch_local_policy_rules() {
            Ok(snap) => (
                format!("local:{}", snap.layer),
                rows_from_packs(&snap.packs),
            ),
            Err(DaemonPolicyError::Refused { .. }) => match fetch_status_fallback_rules() {
                Some(list) => ("local:status".to_owned(), list),
                None => (
                    "offline:essentials".to_owned(),
                    rows_from_packs(&[essentials_pack()]),
                ),
            },
            Err(DaemonPolicyError::Unreachable(_))
                if detect_install_profile() != InstallProfile::Protected =>
            {
                (
                    "offline:essentials".to_owned(),
                    rows_from_packs(&[essentials_pack()]),
                )
            }
            Err(err) => return daemon_err_to_exit("policy.list", err, &context, output.json),
        },
    };
    if let Some(ref filter) = pack_filter {
        rows.retain(|r| r.pack_id == *filter);
    }
    let payload = PolicyListPayload {
        source,
        rule_count: rows.len(),
        rules: rows,
    };
    if output.json {
        return emit_json_success(
            "policy.list",
            payload,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Source", &payload.source));
    for r in &payload.rules {
        let lock = if r.locked { " [locked]" } else { "" };
        println!(
            "{}",
            term.kv(
                &r.rule_id,
                &format!("{} ({}){lock} - {}", mode_str(r.mode), r.pack_id, r.title)
            )
        );
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_pull(
    out_dir: Option<PathBuf>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => return usage_err("policy.pull", msg, output.json),
    };
    if let PolicyTargetContext::Server { base_url } = &context {
        return run_server_pull(base_url, out_dir.as_deref(), &output);
    }
    if let Err(err) = send_local_policy_ipc(LocalCommandKind::Reload, "", Vec::new()) {
        return daemon_err_to_exit("policy.pull", err, &context, output.json);
    }
    let status = match fetch_local_policy_status() {
        Ok(s) => s,
        Err(err) => return daemon_err_to_exit("policy.pull", err, &context, output.json),
    };
    let mut written_path = None;
    if let Some(ref dir) = out_dir {
        let rules = match fetch_local_policy_rules() {
            Ok(r) => r,
            Err(err) => return daemon_err_to_exit("policy.pull", err, &context, output.json),
        };
        if let Err(err) = ensure_safe_dir_all(dir, false) {
            return emit_cli_err(
                "policy.pull",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "PULL_IO_ERROR",
                    class: "IO",
                    message: err.to_string(),
                    message_id: "PULL_IO_ERROR",
                    fix: "Use a writable non-symlink directory.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
        let target = dir.join("packs.json");
        let encoded = match serde_json::to_vec_pretty(&rules.packs) {
            Ok(b) => b,
            Err(e) => return usage_err("policy.pull", e.to_string(), output.json),
        };
        if let Err(err) = atomic_write_bytes(&target, &encoded, false) {
            return emit_cli_err(
                "policy.pull",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "PULL_IO_ERROR",
                    class: "IO",
                    message: err.to_string(),
                    message_id: "PULL_IO_ERROR",
                    fix: "Check directory write permissions.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
        written_path = Some(target.display().to_string());
    }
    let payload = LocalPullPayload {
        layer: status.layer,
        current_revision: status.current_revision,
        effective_hash: status.effective_hash,
        pack_count: status.pack_count,
        written_path,
    };
    if output.json {
        return emit_json_success(
            "policy.pull",
            payload,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Layer", &payload.layer));
    println!(
        "{}",
        term.kv("Current revision", &payload.current_revision.to_string())
    );
    println!("{}", term.kv("Effective hash", &payload.effective_hash));
    if let Some(ref p) = payload.written_path {
        println!("{}", term.kv("Saved to", p));
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn usage_err(cmd: &str, message: String, json: bool) -> ExitCode {
    emit_cli_err(
        cmd,
        CliErrorDetail {
            code: "GRDR-CLI-0002",
            reason: "INVALID_ARGUMENT",
            class: "USAGE",
            message,
            message_id: "INVALID_ARGUMENT",
            fix: "Run `grdr policy --help` for usage.",
        },
        ExitStatusCode::Usage,
        json,
    )
}

fn fetch_status_fallback_rules() -> Option<Vec<PolicyRuleRow>> {
    let resp = send_local_policy_ipc(LocalCommandKind::Status, "", Vec::new()).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&resp.payload).ok()?;
    let arr = val.get("rules")?.as_array()?;
    let mut rows = Vec::with_capacity(arr.len());
    for item in arr {
        let mode = match item
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("watch")
            .to_ascii_lowercase()
            .as_str()
        {
            "off" => Mode::Off,
            "watch" => Mode::Watch,
            "ask" => Mode::Ask,
            "block" => Mode::Block,
            _ => Mode::Watch,
        };
        rows.push(PolicyRuleRow {
            pack_id: item
                .get("pack_id")
                .or_else(|| item.get("packId"))
                .and_then(|v| v.as_str())
                .unwrap_or("local")
                .to_owned(),
            rule_id: item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
            title: item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
            mode,
            locked: item
                .get("locked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        });
    }
    Some(rows)
}

fn rows_from_packs(packs: &[PolicyPack]) -> Vec<PolicyRuleRow> {
    let mut out = Vec::new();
    for pack in packs {
        for rule in &pack.rules {
            out.push(PolicyRuleRow {
                pack_id: pack.id.clone(),
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                mode: rule.mode,
                locked: rule.locked,
            });
        }
    }
    out
}
