// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Offline pack validation (`grdr policy check`) and test-vector runner (`grdr policy test`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_core::policy::{
    CompileOptions, PackSignatureStatus, PackTestReport, compile_packs_with_options,
    discover_policy_pack_dirs, essentials_pack, run_pack_vectors_dir,
};
use grdr_model::{KillSwitchState, PolicyPack};
use jiff::Timestamp;
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::policy_cmd::local::{
    PolicyTargetContext, load_packs_from_draft_path, resolve_policy_context,
};
use crate::policy_cmd::server_review::run_server_check;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckedPackInfo {
    pack_id: String,
    version: String,
    rule_count: usize,
    signature_verified: bool,
    signer: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyCheckPayload {
    valid: bool,
    packs: Vec<CheckedPackInfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyTestPayload {
    all_passed: bool,
    reports: Vec<PackTestReport>,
}

pub(crate) fn run_check(
    path: Option<PathBuf>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.check",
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

    let target_dir = path.or_else(|| {
        let cwd = Path::new(".");
        cwd.join("pack.toml").is_file().then(|| cwd.to_path_buf())
    });

    if let PolicyTargetContext::Server { base_url } = &context {
        let Some(ref dir) = target_dir else {
            return emit_cli_err(
                "policy.check",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "MISSING_PACK_PATH",
                    class: "USAGE",
                    message: "server policy check requires a pack directory path".to_owned(),
                    message_id: "MISSING_PACK_PATH",
                    fix: "Pass a pack directory, e.g. `grdr policy check ./my-pack --context server`.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        };
        return run_server_check(base_url, dir, &output);
    }

    let (packs, infos): (Vec<PolicyPack>, Vec<CheckedPackInfo>) = match target_dir {
        Some(ref dir) => match load_packs_from_draft_path(dir) {
            Ok(loaded) => {
                let mut packs = Vec::with_capacity(loaded.len());
                let mut infos = Vec::with_capacity(loaded.len());
                for item in loaded {
                    let (signature_verified, signer) = match item.signature {
                        PackSignatureStatus::Verified { key_id } => (true, Some(key_id)),
                        PackSignatureStatus::UnsignedDraft => (false, None),
                    };
                    infos.push(CheckedPackInfo {
                        pack_id: item.pack.id.clone(),
                        version: item.pack.version.clone(),
                        rule_count: item.pack.rules.len(),
                        signature_verified,
                        signer,
                    });
                    packs.push(item.pack);
                }
                (packs, infos)
            }
            Err(err) => {
                return emit_cli_err(
                    "policy.check",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "POLICY_CHECK_FAILED",
                        class: "VALIDATION",
                        message: err,
                        message_id: "POLICY_CHECK_FAILED",
                        fix: "Fix pack manifest, Cedar syntax, or signature issues.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        },
        None => {
            let pack = essentials_pack();
            let info = CheckedPackInfo {
                pack_id: pack.id.clone(),
                version: pack.version.clone(),
                rule_count: pack.rules.len(),
                signature_verified: true,
                signer: Some("bundled".to_owned()),
            };
            (vec![pack], vec![info])
        }
    };

    if let Err(err) = compile_packs_with_options(
        &packs,
        &KillSwitchState::Inactive,
        "cli-policy-check",
        "local",
        &CompileOptions::default(),
        Timestamp::now(),
    ) {
        return emit_cli_err(
            "policy.check",
            CliErrorDetail {
                code: "GRDR-CLI-0004",
                reason: "POLICY_COMPILE_ERROR",
                class: "VALIDATION",
                message: err.to_string(),
                message_id: "POLICY_COMPILE_ERROR",
                fix: "Resolve Cedar compilation errors and re-run `grdr policy check`.",
            },
            ExitStatusCode::NegativeAnswer,
            output.json,
        );
    }

    let payload = PolicyCheckPayload {
        valid: true,
        packs: infos,
    };
    if output.json {
        return emit_json_success(
            "policy.check",
            payload,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Policy check", "valid"));
    for p in &payload.packs {
        let sig = if p.signature_verified {
            "signed"
        } else {
            "draft"
        };
        println!(
            "  {} v{} ({} rule(s), {sig})",
            p.pack_id, p.version, p.rule_count
        );
    }
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_test(
    path: PathBuf,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.test",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_CONTEXT",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_CONTEXT",
                    fix: "Pass --context local for offline pack vector tests.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };
    let pack_dirs = if path.join("pack.toml").is_file() {
        vec![path]
    } else {
        match discover_policy_pack_dirs(&path) {
            Ok(dirs) if !dirs.is_empty() => dirs,
            Ok(_) => {
                return emit_cli_err(
                    "policy.test",
                    CliErrorDetail {
                        code: "GRDR-CLI-0002",
                        reason: "NO_PACKS_FOUND",
                        class: "NOT_FOUND",
                        message: format!("no policy pack found under `{}`", path.display()),
                        message_id: "NO_PACKS_FOUND",
                        fix: "Pass a pack directory containing pack.toml and tests/*.yaml.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
            Err(err) => {
                return emit_cli_err(
                    "policy.test",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "PACK_DISCOVERY_FAILED",
                        class: "VALIDATION",
                        message: err.to_string(),
                        message_id: "PACK_DISCOVERY_FAILED",
                        fix: "Ensure pack paths are valid non-symlink directories.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        }
    };

    let mut reports = Vec::with_capacity(pack_dirs.len());
    for dir in pack_dirs {
        match run_pack_vectors_dir(&dir) {
            Ok(report) => reports.push(report),
            Err(err) => {
                return emit_cli_err(
                    "policy.test",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "VECTOR_TEST_ERROR",
                        class: "VALIDATION",
                        message: format!("{}: {err}", dir.display()),
                        message_id: "VECTOR_TEST_ERROR",
                        fix: "Check pack Cedar rules and tests/*.yaml syntax.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        }
    }

    let all_passed = reports.iter().all(PackTestReport::all_passed);
    let exit = if all_passed {
        ExitStatusCode::Success
    } else {
        ExitStatusCode::NegativeAnswer
    };
    let payload = PolicyTestPayload {
        all_passed,
        reports,
    };
    if output.json {
        return emit_json_success("policy.test", payload, Some(context.label()), exit);
    }
    let term = TermKit::new(output.plain);
    for report in &payload.reports {
        println!(
            "{}",
            term.kv(
                &report.pack_id,
                &format!(
                    "{}/{} passed ({} failed)",
                    report.passed, report.total, report.failed
                )
            )
        );
        for case in &report.results {
            let tag = if case.passed { "PASS" } else { "FAIL" };
            let extra = case
                .detail
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            println!("  [{tag}] {} -> {:?}{extra}", case.id, case.actual_verdict);
        }
    }
    exit.into_exit_code()
}

pub(crate) fn run_draft_vectors_if_present(draft_dir: &Path, json: bool) -> Result<(), ExitCode> {
    let tests_dir = draft_dir.join("tests");
    let Ok(entries) = std::fs::read_dir(&tests_dir) else {
        return Ok(());
    };
    let has_vectors = entries.flatten().any(|ent| {
        ent.path()
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yaml" || e == "yml")
    });
    if !has_vectors {
        return Ok(());
    }
    match run_pack_vectors_dir(draft_dir) {
        Ok(report) if !report.all_passed() => Err(emit_cli_err(
            "policy.apply",
            CliErrorDetail {
                code: "GRDR-CLI-0004",
                reason: "VECTORS_FAILED",
                class: "VALIDATION",
                message: format!(
                    "draft pack `{}` failed {}/{} test vectors",
                    report.pack_id, report.failed, report.total
                ),
                message_id: "VECTORS_FAILED",
                fix: "Run `grdr policy check` and `grdr policy test` on the draft directory.",
            },
            ExitStatusCode::NegativeAnswer,
            json,
        )),
        Err(err) => Err(emit_cli_err(
            "policy.apply",
            CliErrorDetail {
                code: "GRDR-CLI-0004",
                reason: "VECTORS_ERROR",
                class: "VALIDATION",
                message: err.to_string(),
                message_id: "VECTORS_ERROR",
                fix: "Run `grdr policy check` and `grdr policy test` on the draft directory.",
            },
            ExitStatusCode::NegativeAnswer,
            json,
        )),
        Ok(_) => Ok(()),
    }
}
