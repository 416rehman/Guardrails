// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Output formatting (human text, `--json` envelopes, and SARIF 2.1.0) for `grdr content`.

use std::process::ExitCode;

use clap::ValueEnum;

use grdr_core::detect::fixtures::FixtureSuiteReport;
use grdr_core::detect::l0::L0Portability;
use grdr_core::detect::pack_lint::{CheckStatus, ContentLintReport};

use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::content_sarif::{emit_error_sarif, emit_lint_sarif, emit_test_sarif};
use crate::content_sign::ContentSignResult;

/// Pack text is untrusted: strip terminal control sequences before it reaches a terminal.
fn clean(raw: &str) -> String {
    grdr_strings::sanitize_untrusted_text(raw)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ContentOutputFormat {
    Text,
    Json,
    Sarif,
}

pub fn render_lint_output(
    report: &ContentLintReport,
    fmt: ContentOutputFormat,
    plain: bool,
    context: Option<&str>,
) -> ExitCode {
    let status = if report.passed {
        ExitStatusCode::Success
    } else {
        ExitStatusCode::NegativeAnswer
    };
    match fmt {
        ContentOutputFormat::Json => emit_json_success("content.lint", report, context, status),
        ContentOutputFormat::Sarif => emit_lint_sarif(report, status),
        ContentOutputFormat::Text => {
            let kit = TermKit::new(plain);
            let badge = if report.passed {
                kit.badge("OK")
            } else {
                kit.badge("ERROR")
            };
            println!(
                "{badge} content lint `{}` ({})",
                clean(&report.pack_id),
                clean(&report.version)
            );
            for check in &report.checks {
                let tag = match check.status {
                    CheckStatus::Pass => kit.badge("OK"),
                    CheckStatus::Fail => kit.badge("ERROR"),
                    CheckStatus::NotRun => "[NOT RUN]".to_owned(),
                };
                if let Some(reason) = &check.reason {
                    println!(
                        "  {tag} {:<24} {} ({})",
                        check.id,
                        clean(&check.summary),
                        clean(reason)
                    );
                } else {
                    println!("  {tag} {:<24} {}", check.id, clean(&check.summary));
                }
            }
            if !report.portability.is_empty() {
                let portable = report
                    .portability
                    .iter()
                    .filter(|p| p.portability == L0Portability::Portable)
                    .count();
                let partial = report
                    .portability
                    .iter()
                    .filter(|p| p.portability == L0Portability::PartialWithNote)
                    .count();
                let native = report
                    .portability
                    .iter()
                    .filter(|p| p.portability == L0Portability::NativeOnly)
                    .count();
                let summary =
                    format!("{portable} portable, {partial} partial, {native} native-only");
                println!("  {}", kit.kv("L0 portability", &summary));
            }
            for diag in &report.diagnostics {
                let rule_part = diag.rule_id.as_deref().unwrap_or("-");
                let file_part = diag.file.as_deref().unwrap_or("-");
                eprintln!(
                    "  - [{}] rule={} file={}: {}",
                    clean(&diag.check),
                    clean(rule_part),
                    clean(file_part),
                    clean(&diag.message)
                );
            }
            status.into_exit_code()
        }
    }
}

pub fn render_test_output(
    report: &FixtureSuiteReport,
    fmt: ContentOutputFormat,
    plain: bool,
    context: Option<&str>,
) -> ExitCode {
    let all_ok = report.failed_fixtures == 0
        && report.rule_errors.is_empty()
        && report.concrete_errors.is_empty();
    let status = if all_ok {
        ExitStatusCode::Success
    } else {
        ExitStatusCode::NegativeAnswer
    };
    match fmt {
        ContentOutputFormat::Json => emit_json_success("content.test", report, context, status),
        ContentOutputFormat::Sarif => emit_test_sarif(report, status),
        ContentOutputFormat::Text => {
            let kit = TermKit::new(plain);
            let badge = if all_ok {
                kit.badge("OK")
            } else {
                kit.badge("ERROR")
            };
            println!(
                "{badge} content test `{}`: {}/{} fixtures passed across {} rules",
                clean(&report.pack_id),
                report.passed_fixtures,
                report.total_fixtures,
                report.total_rules
            );
            for err in &report.rule_errors {
                eprintln!("  - rule error: {}", clean(err));
            }
            for err in &report.concrete_errors {
                eprintln!(
                    "  - concrete field error (rule={} fixture={}): {}",
                    clean(&err.rule_id),
                    clean(&err.fixture_id),
                    clean(&err.message)
                );
            }
            for item in &report.results {
                if !item.passed {
                    let detail = item.detail.as_deref().unwrap_or("fixture mismatch");
                    eprintln!(
                        "  - FAIL rule={} fixture={} ({}): {}",
                        clean(&item.rule_id),
                        clean(&item.fixture_id),
                        clean(&item.source_file),
                        clean(detail)
                    );
                }
            }
            status.into_exit_code()
        }
    }
}

pub fn render_sign_output(
    result: &ContentSignResult,
    json: bool,
    plain: bool,
    context: Option<&str>,
) -> ExitCode {
    if json {
        return emit_json_success("content.sign", result, context, ExitStatusCode::Success);
    }
    let kit = TermKit::new(plain);
    println!(
        "{} signed detection pack `{}`",
        kit.badge("OK"),
        clean(&result.pack_id)
    );
    println!("  {}", kit.kv("Version", &clean(&result.version)));
    println!("  {}", kit.kv("Signer ref", &clean(&result.signer_ref)));
    println!("  {}", kit.kv("Public key", &result.verifier_ed25519_b64));
    println!("  {}", kit.kv("Manifest SHA256", &result.manifest_sha256));
    println!(
        "  {}",
        kit.kv("Files signed", &result.files_signed.to_string())
    );
    println!(
        "  {}",
        kit.kv("Signature path", &clean(&result.signature_path))
    );
    ExitCode::SUCCESS
}

pub struct ContentErrorSpec {
    pub command_type: &'static str,
    pub code: &'static str,
    pub reason: &'static str,
    pub message: String,
    pub fix: &'static str,
}

pub fn emit_content_error(
    spec: ContentErrorSpec,
    fmt: ContentOutputFormat,
    context: Option<&str>,
    exit_status: ExitStatusCode,
) -> ExitCode {
    match fmt {
        ContentOutputFormat::Json => emit_json_error(
            spec.command_type,
            CliErrorDetail {
                code: spec.code,
                reason: spec.reason,
                class: "content_error",
                message: spec.message,
                message_id: spec.reason,
                fix: spec.fix,
            },
            context,
            exit_status,
        ),
        ContentOutputFormat::Sarif => {
            eprintln!("{}: {}", spec.code, clean(&spec.message));
            emit_error_sarif(spec.code, &spec.message, exit_status)
        }
        ContentOutputFormat::Text => {
            eprintln!("{}: {}", spec.code, clean(&spec.message));
            exit_status.into_exit_code()
        }
    }
}
