// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Check and replay a draft through the server's policy review workflow.

use std::path::Path;
use std::process::ExitCode;

use grdr_model::PolicyPack;

use crate::caller::{Caller, detect_caller};
use crate::cli_contract::CliErrorDetail;
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::ExitStatusCode;
use crate::policy_cmd::local::load_packs_from_draft_path;
use crate::policy_cmd::replay::{PolicyReplayPayload, emit_replay_output};
use crate::policy_cmd::server::{ServerClientError, ServerPolicyClient, server_err_to_exit};
use crate::policy_cmd::server_ops::{emit_server_change, replace_pack_operations};

pub(crate) fn run_server_check(base_url: &str, dir: &Path, output: &OutputFlags) -> ExitCode {
    if detect_caller() == Caller::Agent {
        return refuse_server_preview("policy.check", output);
    }
    let loaded = match load_packs_from_draft_path(dir) {
        Ok(l) => l,
        Err(err) => {
            return emit_cli_err(
                "policy.check",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "DRAFT_LOAD_FAILED",
                    class: "VALIDATION",
                    message: err,
                    message_id: "DRAFT_LOAD_FAILED",
                    fix: "Fix local pack errors before checking against the server.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    };
    let packs: Vec<PolicyPack> = loaded.into_iter().map(|l| l.pack).collect();
    let pack_id = packs
        .first()
        .map_or_else(|| "local-draft".to_owned(), |p| p.id.clone());
    let client = match ServerPolicyClient::new(base_url) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.check", e, output.json),
    };
    let ops = replace_pack_operations(&packs);
    let created = match client.create_policy_change(
        &format!("Check draft {pack_id}"),
        "CLI policy check",
        &dir.display().to_string(),
        "human",
        ops,
    ) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.check", e, output.json),
    };
    let checked = match client.check_policy_change(&created.id) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.check", e, output.json),
    };
    let exit = if checked.change_state == "FAILED" {
        ExitStatusCode::NegativeAnswer
    } else {
        ExitStatusCode::Success
    };
    emit_server_change("policy.check", base_url, checked, exit, output)
}

pub(crate) fn run_server_replay(
    base_url: &str,
    draft: &Path,
    draft_packs: &[PolicyPack],
    window: &str,
    output: &OutputFlags,
) -> ExitCode {
    if detect_caller() == Caller::Agent {
        return refuse_server_preview("policy.replay", output);
    }
    let client = match ServerPolicyClient::new(base_url) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.replay", e, output.json),
    };
    let pack_id = draft_packs
        .first()
        .map_or_else(|| "local-draft".to_owned(), |p| p.id.clone());
    let ops = replace_pack_operations(draft_packs);
    let created = match client.create_policy_change(
        &format!("Replay draft {pack_id}"),
        &format!("CLI replay over {window}"),
        &draft.display().to_string(),
        "human",
        ops,
    ) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.replay", e, output.json),
    };
    let simulated = match client.simulate_policy_change(&created.id) {
        Ok(c) => c,
        Err(e) => return server_err_to_exit("policy.replay", e, output.json),
    };
    if simulated.change_state == "FAILED" {
        return emit_server_change(
            "policy.replay",
            base_url,
            simulated,
            ExitStatusCode::NegativeAnswer,
            output,
        );
    }
    let Some(summary) = simulated.replay_summary else {
        return server_err_to_exit(
            "policy.replay",
            ServerClientError::Decode("server returned no replay summary".into()),
            output.json,
        );
    };
    let grdr_model::eval::FourBucketSummary {
        matched,
        almost_matched,
        not_matched,
        not_evaluable,
        watch_days,
        ..
    } = summary;
    let total_attempts = matched
        .saturating_add(almost_matched)
        .saturating_add(not_matched)
        .saturating_add(not_evaluable);
    let payload = PolicyReplayPayload {
        window: format!("{watch_days}d (server)"),
        draft_packs: draft_packs.iter().map(|p| p.id.clone()).collect(),
        total_attempts,
        matched,
        almost_matched,
        not_matched,
        not_evaluable,
        per_rule: Vec::new(),
    };
    emit_replay_output(&payload, base_url, output)
}

fn refuse_server_preview(cmd: &str, output: &OutputFlags) -> ExitCode {
    emit_cli_err(
        cmd,
        CliErrorDetail {
            code: "GRDR-CLI-0001",
            reason: "AGENT_CALLER_REFUSED",
            class: "DENIED",
            message: "Server policy previews create a change record and require a person."
                .to_owned(),
            message_id: "AGENT_CALLER_REFUSED",
            fix: "Use --context local to preview without creating a server change.",
        },
        ExitStatusCode::Refused,
        output.json,
    )
}
