// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Local and server 4-bucket historical replay command (`grdr policy replay`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use grdr_core::policy::replay_pack_4bucket;
use grdr_model::eval::{FourBucketSummary, ReplayBucket};
use grdr_model::{Mode, PolicyPack};
use serde::Serialize;

use crate::cli_commands::CliModeArg;
use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::policy_cmd::local::{
    PolicyTargetContext, load_local_replay_records, load_packs_from_draft_path, mode_from_cli,
    parse_window_duration, resolve_policy_context,
};
use crate::policy_cmd::server_review::run_server_replay;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuleReplayBreakdown {
    pub(crate) rule_id: String,
    pub(crate) candidate_mode: Mode,
    pub(crate) summary: FourBucketSummary,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyReplayPayload {
    pub(crate) window: String,
    pub(crate) draft_packs: Vec<String>,
    pub(crate) total_attempts: u64,
    pub(crate) matched: u64,
    pub(crate) almost_matched: u64,
    pub(crate) not_matched: u64,
    pub(crate) not_evaluable: u64,
    pub(crate) per_rule: Vec<RuleReplayBreakdown>,
}

pub(crate) fn run_replay(
    draft: PathBuf,
    window: String,
    mode_arg: Option<CliModeArg>,
    history: Option<PathBuf>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.replay",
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
    let (window_dur, watched_days) = match parse_window_duration(&window) {
        Ok(v) => v,
        Err(msg) => {
            return emit_cli_err(
                "policy.replay",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_WINDOW",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_WINDOW",
                    fix: "Provide a duration like --window 7d or --window 24h.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };

    let loaded = match load_packs_from_draft_path(&draft) {
        Ok(l) => l,
        Err(err) => {
            return emit_cli_err(
                "policy.replay",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "DRAFT_LOAD_FAILED",
                    class: "VALIDATION",
                    message: err,
                    message_id: "DRAFT_LOAD_FAILED",
                    fix: "Fix policy pack syntax before running replay.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    };
    let mut draft_packs: Vec<PolicyPack> = loaded.into_iter().map(|l| l.pack).collect();
    if let Some(m) = mode_arg.map(mode_from_cli) {
        for pack in &mut draft_packs {
            for rule in &mut pack.rules {
                rule.mode = m;
            }
        }
    }

    if let PolicyTargetContext::Server { base_url } = &context {
        return run_server_replay(base_url, &draft, &draft_packs, &window, &output);
    }

    let records = match load_local_replay_records(window_dur, history.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            return emit_cli_err(
                "policy.replay",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "HISTORY_LOAD_FAILED",
                    class: "IO",
                    message: err,
                    message_id: "HISTORY_LOAD_FAILED",
                    fix: "Provide a valid --history JSONL file or ensure local receipts are readable.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    };

    let mut per_attempt: BTreeMap<String, ReplayBucket> = BTreeMap::new();
    for rec in &records {
        per_attempt.insert(rec.attempt.id.clone(), ReplayBucket::NotMatched);
    }
    let mut per_rule = Vec::new();
    for pack in &draft_packs {
        for rule in &pack.rules {
            let candidate_mode = mode_arg.map(mode_from_cli).unwrap_or(rule.mode);
            let res = match replay_pack_4bucket(&records, rule, candidate_mode, watched_days, 1) {
                Ok(r) => r,
                Err(err) => {
                    return emit_cli_err(
                        "policy.replay",
                        CliErrorDetail {
                            code: "GRDR-CLI-0004",
                            reason: "REPLAY_FAILED",
                            class: "VALIDATION",
                            message: err.to_string(),
                            message_id: "REPLAY_FAILED",
                            fix: "Inspect the draft rule Cedar syntax and limits.",
                        },
                        ExitStatusCode::NegativeAnswer,
                        output.json,
                    );
                }
            };
            for (att_id, bucket) in res.bucket_by_attempt_id {
                let entry = per_attempt
                    .entry(att_id)
                    .or_insert(ReplayBucket::NotMatched);
                *entry = merge_replay_bucket(*entry, bucket);
            }
            per_rule.push(RuleReplayBreakdown {
                rule_id: res.rule_id,
                candidate_mode: res.candidate_mode,
                summary: res.summary,
            });
        }
    }

    let mut matched: u64 = 0;
    let mut almost_matched: u64 = 0;
    let mut not_matched: u64 = 0;
    let mut not_evaluable: u64 = 0;
    for bucket in per_attempt.values() {
        match bucket {
            ReplayBucket::Matched => matched = matched.saturating_add(1),
            ReplayBucket::AlmostMatched => almost_matched = almost_matched.saturating_add(1),
            ReplayBucket::NotMatched => not_matched = not_matched.saturating_add(1),
            ReplayBucket::NotEvaluable => not_evaluable = not_evaluable.saturating_add(1),
        }
    }
    let payload = PolicyReplayPayload {
        window,
        draft_packs: draft_packs.iter().map(|p| p.id.clone()).collect(),
        total_attempts: u64::try_from(records.len()).unwrap_or(u64::MAX),
        matched,
        almost_matched,
        not_matched,
        not_evaluable,
        per_rule,
    };
    emit_replay_output(&payload, context.label(), &output)
}

pub(crate) fn emit_replay_output(
    payload: &PolicyReplayPayload,
    context_label: &str,
    output: &OutputFlags,
) -> ExitCode {
    if output.json {
        return emit_json_success(
            "policy.replay",
            payload,
            Some(context_label),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Window", &payload.window));
    println!(
        "{}",
        term.kv("Total evaluated", &payload.total_attempts.to_string())
    );
    println!("{}", term.kv("Matched", &payload.matched.to_string()));
    println!(
        "{}",
        term.kv("Almost matched", &payload.almost_matched.to_string())
    );
    println!(
        "{}",
        term.kv("Not matched", &payload.not_matched.to_string())
    );
    println!(
        "{}",
        term.kv("Not evaluable", &payload.not_evaluable.to_string())
    );
    ExitStatusCode::Success.into_exit_code()
}

fn merge_replay_bucket(a: ReplayBucket, b: ReplayBucket) -> ReplayBucket {
    match (a, b) {
        (ReplayBucket::Matched, _) | (_, ReplayBucket::Matched) => ReplayBucket::Matched,
        (ReplayBucket::AlmostMatched, _) | (_, ReplayBucket::AlmostMatched) => {
            ReplayBucket::AlmostMatched
        }
        (ReplayBucket::NotEvaluable, _) | (_, ReplayBucket::NotEvaluable) => {
            ReplayBucket::NotEvaluable
        }
        (ReplayBucket::NotMatched, ReplayBucket::NotMatched) => ReplayBucket::NotMatched,
    }
}
