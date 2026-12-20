// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Policy comparison and rule explanations.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_core::policy::{
    PolicyPackDiff, diff_policy_packs, embedded_base_pack, essentials_pack, explain_policy_rule,
};
use grdr_model::PolicyPack;
use grdr_store_local::policy_revisions::{compute_local_packs_hash, merge_local_policy_packs};
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::policy_cmd::local::{
    PolicyTargetContext, fetch_local_policy_rules, find_rule_in_packs, load_packs_from_draft_path,
    mode_str, resolve_policy_context,
};
use crate::policy_cmd::server::{ServerPolicyClient, server_err_to_exit};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyDiffPayload {
    effective_hash_before: String,
    effective_hash_after: String,
    #[serde(flatten)]
    diff: PolicyPackDiff,
}

pub(crate) fn run_diff(
    draft: Option<PathBuf>,
    base: Option<PathBuf>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.diff",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_CONTEXT",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_CONTEXT",
                    fix: "Use --context local or a valid server URL.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };
    let candidate_dir = match draft.or_else(|| {
        let cwd = Path::new(".");
        cwd.join("pack.toml").is_file().then(|| cwd.to_path_buf())
    }) {
        Some(d) => d,
        None => {
            return emit_cli_err(
                "policy.diff",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "MISSING_DRAFT",
                    class: "USAGE",
                    message:
                        "policy diff requires --draft <dir> (or running inside a pack directory)"
                            .to_owned(),
                    message_id: "MISSING_DRAFT",
                    fix: "Pass --draft <pack-dir> to compare against active policy.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };
    let candidate_packs: Vec<PolicyPack> = match load_packs_from_draft_path(&candidate_dir) {
        Ok(loaded) => loaded.into_iter().map(|l| l.pack).collect(),
        Err(err) => {
            return emit_cli_err(
                "policy.diff",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "DRAFT_LOAD_FAILED",
                    class: "VALIDATION",
                    message: err,
                    message_id: "DRAFT_LOAD_FAILED",
                    fix: "Fix draft pack errors before diffing.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    };

    let base_packs: Vec<PolicyPack> = match base {
        Some(ref base_dir) => match load_packs_from_draft_path(base_dir) {
            Ok(loaded) => loaded.into_iter().map(|l| l.pack).collect(),
            Err(err) => {
                return emit_cli_err(
                    "policy.diff",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "BASE_LOAD_FAILED",
                        class: "VALIDATION",
                        message: err,
                        message_id: "BASE_LOAD_FAILED",
                        fix: "Ensure --base points to a valid policy pack directory.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        },
        None => match resolve_live_packs(&context, "policy.diff", output.json) {
            Ok(p) => p,
            Err(code) => return code,
        },
    };

    let candidate_packs = if base.is_none() {
        merge_local_policy_packs(base_packs.clone(), candidate_packs)
    } else {
        candidate_packs
    };
    let payload = PolicyDiffPayload {
        effective_hash_before: compute_local_packs_hash(&base_packs),
        effective_hash_after: compute_local_packs_hash(&candidate_packs),
        diff: diff_policy_packs(&base_packs, &candidate_packs),
    };
    if output.json {
        return emit_json_success(
            "policy.diff",
            payload,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    let diff = payload.diff;
    println!("{}", term.kv("Effect", &format!("{:?}", diff.effect)));
    println!("{}", term.kv("Before hash", &payload.effective_hash_before));
    println!("{}", term.kv("After hash", &payload.effective_hash_after));
    if diff.entries.is_empty() {
        println!("No rule differences.");
    } else {
        for entry in &diff.entries {
            let before_m = entry.previous_mode.map_or("-", mode_str);
            let after_m = entry.candidate_mode.map_or("-", mode_str);
            println!(
                "  {:?} {} ({before_m} -> {after_m}) [{:?}]: {}",
                entry.change_kind, entry.rule_id, entry.effect, entry.summary
            );
        }
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_explain(
    rule_id: String,
    draft: Option<PathBuf>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.explain",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_CONTEXT",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_CONTEXT",
                    fix: "Use --context local or a valid server URL.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };

    let mut packs = Vec::new();
    if let Some(ref draft_dir) = draft {
        match load_packs_from_draft_path(draft_dir) {
            Ok(loaded) => packs.extend(loaded.into_iter().map(|l| l.pack)),
            Err(err) => {
                return emit_cli_err(
                    "policy.explain",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "DRAFT_LOAD_FAILED",
                        class: "VALIDATION",
                        message: err,
                        message_id: "DRAFT_LOAD_FAILED",
                        fix: "Ensure --draft points to a valid policy pack directory.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        }
    } else {
        match resolve_live_packs(&context, "policy.explain", output.json) {
            Ok(live) => packs.extend(live),
            Err(code) => return code,
        }
    }
    if let Ok(base_pack) = embedded_base_pack()
        && !packs.iter().any(|p| p.id == base_pack.id)
    {
        packs.push(base_pack);
    }

    let Some((pack, rule)) = find_rule_in_packs(&packs, &rule_id) else {
        return emit_cli_err(
            "policy.explain",
            CliErrorDetail {
                code: "GRDR-CLI-0002",
                reason: "RULE_NOT_FOUND",
                class: "NOT_FOUND",
                message: format!("policy rule `{rule_id}` not found"),
                message_id: "RULE_NOT_FOUND",
                fix: "Run `grdr policy list` or pass --draft <pack-dir> to inspect a local draft rule.",
            },
            ExitStatusCode::NegativeAnswer,
            output.json,
        );
    };

    let explanation = match explain_policy_rule(&pack.id, rule) {
        Ok(e) => e,
        Err(err) => {
            return emit_cli_err(
                "policy.explain",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "EXPLAIN_FAILED",
                    class: "VALIDATION",
                    message: err.to_string(),
                    message_id: "EXPLAIN_FAILED",
                    fix: "Fix Cedar syntax in the rule before explaining.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    };

    if output.json {
        return emit_json_success(
            "policy.explain",
            explanation,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Rule", &explanation.rule_id));
    println!("{}", term.kv("Pack", &explanation.pack_id));
    println!("{}", term.kv("Class", &explanation.rule_class));
    println!("{}", term.kv("Mode", mode_str(explanation.mode)));
    println!(
        "{}",
        term.kv("Minimum grade", &format!("{:?}", explanation.min_grade))
    );
    println!(
        "{}",
        term.kv("Final", if explanation.final_rule { "yes" } else { "no" })
    );
    println!("{}", term.kv("Principal", &explanation.principal));
    println!("{}", term.kv("Actions", &explanation.actions.join(", ")));
    println!("{}", term.kv("Effect", &explanation.effect_summary));
    println!("{}", term.kv("Plain English", &explanation.plain_english));
    ExitStatusCode::Success.into_exit_code()
}

fn resolve_live_packs(
    context: &PolicyTargetContext,
    cmd: &str,
    json: bool,
) -> Result<Vec<PolicyPack>, ExitCode> {
    match context {
        PolicyTargetContext::Server { base_url } => {
            let client =
                ServerPolicyClient::new(base_url).map_err(|e| server_err_to_exit(cmd, e, json))?;
            client
                .list_packs()
                .map_err(|e| server_err_to_exit(cmd, e, json))
        }
        PolicyTargetContext::Local => match fetch_local_policy_rules() {
            Ok(snap) => Ok(snap.packs),
            Err(_) => Ok(vec![essentials_pack()]),
        },
    }
}
