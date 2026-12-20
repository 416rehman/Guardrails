// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr content` CLI command (`lint`, `test`, `sign`) for detection packs (`Design 13 s.12`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};

use grdr_core::detect::pack_lint::{ContentLintOptions, lint_detection_pack, test_detection_pack};

use crate::cli_inspect::OutputFlags;
use crate::cli_term::ExitStatusCode;
use crate::content_render::{
    ContentErrorSpec, ContentOutputFormat, emit_content_error, render_lint_output,
    render_sign_output, render_test_output,
};
use crate::content_sign::sign_detection_pack;

#[derive(Debug, Subcommand)]
pub enum ContentCommand {
    /// Run mandatory offline lint checks on a detection pack directory.
    Lint(ContentLintArgs),
    /// Run detection pack fixtures through the production SigmaDetectionEngine.
    Test(ContentTestArgs),
    /// Sign a detection pack directory into `signature.json` with an organisation Ed25519 key.
    Sign(ContentSignArgs),
}

#[derive(Debug, Args)]
pub struct ContentLintArgs {
    #[arg(value_name = "DIR")]
    pub dir: PathBuf,
    #[arg(long)]
    pub trust_roots: Option<PathBuf>,
    #[arg(long)]
    pub mappings: Option<PathBuf>,
    #[arg(long)]
    pub mappings_pack_id: Option<String>,
    #[arg(long)]
    pub baseline: Option<PathBuf>,
    #[arg(long)]
    pub corpus: Option<PathBuf>,
    #[arg(long)]
    pub benchmark: bool,
    #[arg(long, conflicts_with = "json", conflicts_with = "format")]
    pub sarif: bool,
    #[arg(long, value_enum, conflicts_with = "json", conflicts_with = "sarif")]
    pub format: Option<ContentOutputFormat>,
    #[arg(long)]
    pub context: Option<String>,
    #[command(flatten)]
    pub output: OutputFlags,
}

#[derive(Debug, Args)]
pub struct ContentTestArgs {
    #[arg(value_name = "DIR")]
    pub dir: PathBuf,
    /// Trust roots that verify the pack's own signature.json (default: trust-roots.toml beside the pack).
    #[arg(long)]
    pub trust_roots: Option<PathBuf>,
    #[arg(long, conflicts_with = "json", conflicts_with = "format")]
    pub sarif: bool,
    #[arg(long, value_enum, conflicts_with = "json", conflicts_with = "sarif")]
    pub format: Option<ContentOutputFormat>,
    #[arg(long)]
    pub context: Option<String>,
    #[command(flatten)]
    pub output: OutputFlags,
}

#[derive(Debug, Args)]
pub struct ContentSignArgs {
    #[arg(value_name = "DIR")]
    pub dir: PathBuf,
    #[arg(long)]
    pub key: String,
    #[arg(long)]
    pub signer_ref: Option<String>,
    #[arg(long)]
    pub keystore_dir: Option<PathBuf>,
    #[arg(long)]
    pub trust_roots: Option<PathBuf>,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub context: Option<String>,
    #[command(flatten)]
    pub output: OutputFlags,
}

pub fn handle_content_command(action: ContentCommand) -> ExitCode {
    match action {
        ContentCommand::Lint(args) => run_lint(args),
        ContentCommand::Test(args) => run_test(args),
        ContentCommand::Sign(args) => run_sign(args),
    }
}

fn resolve_format(
    json: bool,
    sarif: bool,
    explicit: Option<ContentOutputFormat>,
) -> ContentOutputFormat {
    if sarif {
        return ContentOutputFormat::Sarif;
    }
    if json {
        return ContentOutputFormat::Json;
    }
    explicit.unwrap_or(ContentOutputFormat::Text)
}

fn run_lint(args: ContentLintArgs) -> ExitCode {
    let fmt = resolve_format(args.output.json, args.sarif, args.format);
    let opts = ContentLintOptions {
        trust_roots: args.trust_roots,
        mappings_dir: args.mappings,
        mappings_pack_id: args.mappings_pack_id,
        baseline_dir: args.baseline,
        corpus_path: args.corpus,
        run_benchmark: args.benchmark,
    };
    match lint_detection_pack(&args.dir, &opts) {
        Ok(report) => render_lint_output(&report, fmt, args.output.plain, args.context.as_deref()),
        Err(err) => emit_content_error(
            ContentErrorSpec {
                command_type: "content.lint",
                code: "GRDR-CLI-0007",
                reason: "content_lint_failed",
                message: err.to_string(),
                fix: "Check pack.toml, rules/, and tests/ in the detection pack directory.",
            },
            fmt,
            args.context.as_deref(),
            ExitStatusCode::NegativeAnswer,
        ),
    }
}

fn run_test(args: ContentTestArgs) -> ExitCode {
    let fmt = resolve_format(args.output.json, args.sarif, args.format);
    match test_detection_pack(&args.dir, args.trust_roots.as_deref()) {
        Ok(report) => render_test_output(&report, fmt, args.output.plain, args.context.as_deref()),
        Err(err) => emit_content_error(
            ContentErrorSpec {
                command_type: "content.test",
                code: "GRDR-CLI-0007",
                reason: "content_test_failed",
                message: err.to_string(),
                fix: "Check rules/ and tests/*.yaml inside the detection pack directory.",
            },
            fmt,
            args.context.as_deref(),
            ExitStatusCode::NegativeAnswer,
        ),
    }
}

fn run_sign(args: ContentSignArgs) -> ExitCode {
    let fmt = if args.output.json {
        ContentOutputFormat::Json
    } else {
        ContentOutputFormat::Text
    };
    match sign_detection_pack(
        &args.dir,
        &args.key,
        args.signer_ref.as_deref(),
        args.keystore_dir.as_deref(),
        args.trust_roots.as_deref(),
        args.out.as_deref(),
    ) {
        Ok(res) => render_sign_output(
            &res,
            args.output.json,
            args.output.plain,
            args.context.as_deref(),
        ),
        Err(msg) => emit_content_error(
            ContentErrorSpec {
                command_type: "content.sign",
                code: "GRDR-CLI-0008",
                reason: "content_sign_failed",
                message: msg,
                fix: "Pass a valid regular key file or OS keystore key name with `--key`.",
            },
            fmt,
            args.context.as_deref(),
            ExitStatusCode::NegativeAnswer,
        ),
    }
}
