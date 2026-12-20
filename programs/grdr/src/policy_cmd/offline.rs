// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Offline pack scaffolding (`grdr policy init`) and lossless formatting (`grdr policy fmt`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_core::policy::format_cedar_source;
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all, read_bounded_utf8};
use crate::policy_cmd::local::{collect_cedar_files, resolve_policy_context};

const MAX_CEDAR_FORMAT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitPackPayload {
    pack_id: String,
    dir: String,
    files: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FmtFileReport {
    path: String,
    changed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FmtSummaryPayload {
    check_only: bool,
    checked: usize,
    changed: usize,
    files: Vec<FmtFileReport>,
}

pub(crate) fn run_init(
    dir: PathBuf,
    id: Option<String>,
    name: Option<String>,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.init",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_CONTEXT",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_CONTEXT",
                    fix: "Pass --context local or a valid server URL.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };
    if let Ok(meta) = std::fs::symlink_metadata(&dir)
        && meta.file_type().is_symlink()
    {
        return emit_cli_err(
            "policy.init",
            CliErrorDetail {
                code: "GRDR-CLI-0002",
                reason: "INVALID_PATH",
                class: "USAGE",
                message: format!("refusing symlink policy directory `{}`", dir.display()),
                message_id: "INVALID_PATH",
                fix: "Pass a real non-symlink directory.",
            },
            ExitStatusCode::Usage,
            output.json,
        );
    }
    for existing in [
        dir.join("pack.toml"),
        dir.join("rules").join("custom.cedar"),
        dir.join("tests").join("vectors.yaml"),
    ] {
        if std::fs::symlink_metadata(&existing).is_ok() {
            return emit_cli_err(
                "policy.init",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "PACK_ALREADY_EXISTS",
                    class: "CONFLICT",
                    message: format!("`{}` already exists", existing.display()),
                    message_id: "PACK_ALREADY_EXISTS",
                    fix: "Choose an empty directory or edit the existing pack directly.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    }
    let display_name = name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref dn) = display_name
        && dn.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return emit_cli_err(
            "policy.init",
            CliErrorDetail {
                code: "GRDR-CLI-0002",
                reason: "INVALID_PACK_NAME",
                class: "USAGE",
                message: "pack display name must not contain control characters".to_owned(),
                message_id: "INVALID_PACK_NAME",
                fix: "Pass a plain single-line --name value.",
            },
            ExitStatusCode::Usage,
            output.json,
        );
    }
    let raw_id = id.unwrap_or_else(|| derive_pack_id(&dir));
    let pack_id = sanitize_pack_id(&raw_id);
    if pack_id.is_empty() {
        return emit_cli_err(
            "policy.init",
            CliErrorDetail {
                code: "GRDR-CLI-0002",
                reason: "INVALID_PACK_ID",
                class: "USAGE",
                message: "pack identifier must contain ASCII letters or digits".to_owned(),
                message_id: "INVALID_PACK_ID",
                fix: "Supply --id with lowercase letters, digits, dots, underscores, or hyphens.",
            },
            ExitStatusCode::Usage,
            output.json,
        );
    }
    let rule_id = format!("{pack_id}.watch-metadata-egress");

    let rules_dir = dir.join("rules");
    let tests_dir = dir.join("tests");
    for d in [&dir, &rules_dir, &tests_dir] {
        if let Err(err) = ensure_safe_dir_all(d, false) {
            return emit_cli_err(
                "policy.init",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "INIT_IO_ERROR",
                    class: "IO",
                    message: err.to_string(),
                    message_id: "INIT_IO_ERROR",
                    fix: "Use a writable non-symlink directory.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    }

    let manifest = format!(
        "id = \"{pack_id}\"\n\
         version = \"0.1.0\"\n\
         kind = \"policy\"\n\
         per_person_scoring = false\n\
         commands = []\n\
         executables = []\n\
         urls = []\n\
         env_vars_to_set = []\n\
         mcp_servers_to_start = []\n\n\
         [[reads]]\n\
         path = \"resource.classes\"\n\
         data_class = \"structural\"\n\n\
         [[reads]]\n\
         path = \"context.grants\"\n\
         data_class = \"structural\"\n"
    );
    let brand = grdr_strings::BRAND_SHORT_NAME;
    let header_title = display_name.as_deref().unwrap_or(pack_id.as_str());
    let cedar = format!(
        "// Starter local {brand} policy pack: {header_title}\n\n\
         @id(\"{rule_id}\")\n\
         @class(\"egress\")\n\
         @max_mode(\"Block\")\n\
         @min_grade(\"G1\")\n\
         @on_loss(\"step-up\")\n\
         @message(\"Observed outbound request matching local starter rule.\")\n\
         @steer(\"Avoid calling cloud metadata endpoints from coding agents.\")\n\
         forbid (\n\
           principal is Grdr::Session,\n\
           action == Grdr::Action::\"net.request\",\n\
           resource is Grdr::Endpoint\n\
         )\n\
         when {{\n\
           resource.classes.contains(\"metadata-endpoint\")\n\
         }};\n"
    );
    let vectors = format!(
        "format: grdr.policy-tests.v1\n\
         pack_id: {pack_id}\n\
         vectors:\n\
           - id: vec.local.metadata.positive\n\
             expect_verdict: Deny\n\
             expect_rule: {rule_id}\n\
             action: net.request\n\
             target: \"169.254.169.254/latest/meta-data\"\n\
             port: 80\n\
           - id: vec.local.health.negative\n\
             expect_verdict: Allow\n\
             action: net.request\n\
             target: \"https://api.example/v1/health\"\n\
             port: 443\n"
    );

    let pack_toml_path = dir.join("pack.toml");
    let cedar_path = rules_dir.join("custom.cedar");
    let vectors_path = tests_dir.join("vectors.yaml");
    for (path, content) in [
        (&pack_toml_path, manifest.as_bytes()),
        (&cedar_path, cedar.as_bytes()),
        (&vectors_path, vectors.as_bytes()),
    ] {
        if let Err(err) = atomic_write_bytes(path, content, false) {
            return emit_cli_err(
                "policy.init",
                CliErrorDetail {
                    code: "GRDR-CLI-0004",
                    reason: "INIT_IO_ERROR",
                    class: "IO",
                    message: err.to_string(),
                    message_id: "INIT_IO_ERROR",
                    fix: "Ensure the target directory is writable.",
                },
                ExitStatusCode::NegativeAnswer,
                output.json,
            );
        }
    }

    let payload = InitPackPayload {
        pack_id,
        dir: dir.display().to_string(),
        files: vec![
            pack_toml_path.display().to_string(),
            cedar_path.display().to_string(),
            vectors_path.display().to_string(),
        ],
    };
    if output.json {
        return emit_json_success(
            "policy.init",
            payload,
            Some(context.label()),
            ExitStatusCode::Success,
        );
    }
    let term = TermKit::new(output.plain);
    println!("{}", term.kv("Initialized pack", &payload.pack_id));
    println!("{}", term.kv("Directory", &payload.dir));
    println!(
        "{}",
        term.kv(
            "Next",
            &format!(
                "Run `grdr policy check {}` and `grdr policy test {}`.",
                payload.dir, payload.dir
            )
        )
    );
    ExitStatusCode::Success.into_exit_code()
}

pub(crate) fn run_fmt(
    path: PathBuf,
    check_only: bool,
    context_arg: Option<String>,
    output: OutputFlags,
) -> ExitCode {
    let context = match resolve_policy_context(context_arg.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return emit_cli_err(
                "policy.fmt",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_CONTEXT",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_CONTEXT",
                    fix: "Use --context local for formatting local Cedar files.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };
    let files = match collect_cedar_files(&path) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            return emit_cli_err(
                "policy.fmt",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "NO_CEDAR_FILES",
                    class: "NOT_FOUND",
                    message: format!("no .cedar files found under `{}`", path.display()),
                    message_id: "NO_CEDAR_FILES",
                    fix: "Pass a .cedar file or policy pack directory.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
        Err(msg) => {
            return emit_cli_err(
                "policy.fmt",
                CliErrorDetail {
                    code: "GRDR-CLI-0002",
                    reason: "INVALID_PATH",
                    class: "USAGE",
                    message: msg,
                    message_id: "INVALID_PATH",
                    fix: "Pass a valid non-symlink .cedar file or pack directory.",
                },
                ExitStatusCode::Usage,
                output.json,
            );
        }
    };

    let mut reports = Vec::with_capacity(files.len());
    let mut changed_count: usize = 0;
    for file in files {
        let raw = match read_bounded_utf8(&file, MAX_CEDAR_FORMAT_BYTES) {
            Ok(s) => s,
            Err(err) => {
                return emit_cli_err(
                    "policy.fmt",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "READ_FAILED",
                        class: "IO",
                        message: err.to_string(),
                        message_id: "READ_FAILED",
                        fix: "Ensure the file is a regular UTF-8 file.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        };
        let outcome = match format_cedar_source(&raw) {
            Ok(o) => o,
            Err(err) => {
                return emit_cli_err(
                    "policy.fmt",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "CEDAR_SYNTAX_ERROR",
                        class: "VALIDATION",
                        message: format!("{}: {err}", file.display()),
                        message_id: "CEDAR_SYNTAX_ERROR",
                        fix: "Fix Cedar syntax before formatting.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        };
        if outcome.changed {
            changed_count = changed_count.saturating_add(1);
            if !check_only
                && let Err(err) = atomic_write_bytes(&file, outcome.formatted.as_bytes(), false)
            {
                return emit_cli_err(
                    "policy.fmt",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "WRITE_FAILED",
                        class: "IO",
                        message: err.to_string(),
                        message_id: "WRITE_FAILED",
                        fix: "Ensure the policy file is writable.",
                    },
                    ExitStatusCode::NegativeAnswer,
                    output.json,
                );
            }
        }
        reports.push(FmtFileReport {
            path: file.display().to_string(),
            changed: outcome.changed,
        });
    }

    let exit = if check_only && changed_count > 0 {
        ExitStatusCode::NegativeAnswer
    } else {
        ExitStatusCode::Success
    };
    let payload = FmtSummaryPayload {
        check_only,
        checked: reports.len(),
        changed: changed_count,
        files: reports,
    };
    if output.json {
        return emit_json_success("policy.fmt", payload, Some(context.label()), exit);
    }
    let term = TermKit::new(output.plain);
    let label = if check_only {
        "Needs formatting"
    } else {
        "Formatted"
    };
    println!(
        "{}",
        term.kv(
            label,
            &format!("{}/{} file(s)", payload.changed, payload.checked)
        )
    );
    for f in &payload.files {
        if f.changed {
            println!("  {}", f.path);
        }
    }
    exit.into_exit_code()
}

fn derive_pack_id(dir: &Path) -> String {
    let base = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("custom");
    format!("local.{base}")
}

fn sanitize_pack_id(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', '-', '_']);
    if trimmed.contains("..") {
        return String::new();
    }
    trimmed.to_owned()
}
