// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr restore`: freeze a session snapshot if still recording and put workspace files back.

#[path = "restore_glob.rs"]
mod glob;
#[path = "restore_store.rs"]
mod store;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use grdr_schema::limits::load_embedded_limits;
use grdr_store_local::workspace_baseline::{
    BaselineError, NotRestorable, NotRestorableReason, RestoreAction, RestoredPath,
    WorkspaceBaselineStore,
};
use grdr_strings::sanitize_untrusted_text;
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, TermKit};
use glob::PathGlob;
use store::{
    DEFAULT_EXCLUDED, DiskManifest, RESTORES_DIR, RestoreError, baseline_err_to_restore, cli_err,
    find_session_snapshot, has_excluded_component, read_lifecycle, read_manifest,
    resolve_store_dir, validate_session_id,
};

const COMMAND_TYPE: &str = "restore";

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Session identifier whose workspace snapshot to restore.
    #[arg(long)]
    pub session: String,
    /// Limit restore to workspace-relative paths matching this glob (repeatable).
    #[arg(long = "path")]
    pub paths: Vec<String>,
    /// Override the endpoint state directory holding `workspace-baseline/`.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[command(flatten)]
    pub output: OutputFlags,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreOutput {
    session_id: String,
    snapshot_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_path: Option<String>,
    froze_snapshot: bool,
    snapshot_state: String,
    complete: bool,
    restored: Vec<RestoredPath>,
    unchanged: u32,
    changed_after_freeze: Vec<String>,
    not_restorable: Vec<NotRestorable>,
    skipped_paths: Vec<String>,
    verified_digest_sha256: String,
}

enum TargetSelection {
    All,
    Selected {
        targets: Vec<String>,
        skipped_paths: Vec<String>,
    },
    MatchedUnchanged {
        matched_count: u32,
        skipped_paths: Vec<String>,
    },
}

pub fn handle_restore(args: RestoreArgs) -> ExitCode {
    let json = args.output.json;
    match execute_restore(&args) {
        Ok(output) => {
            let status = if output.complete {
                ExitStatusCode::Success
            } else {
                ExitStatusCode::NegativeAnswer
            };
            if json {
                return emit_json_success(COMMAND_TYPE, output, None, status);
            }
            print_human_report(&output, args.output.plain);
            status.into_exit_code()
        }
        Err(err) => emit_cli_err(
            COMMAND_TYPE,
            CliErrorDetail {
                code: err.code,
                reason: err.reason,
                class: err.class,
                message: err.message,
                message_id: err.reason,
                fix: err.fix,
            },
            err.status,
            json,
        ),
    }
}

fn execute_restore(args: &RestoreArgs) -> Result<RestoreOutput, RestoreError> {
    validate_session_id(&args.session)?;
    let globs = parse_globs(&args.paths)?;
    let limits = load_embedded_limits()
        .map_err(|err| {
            cli_err(
                "GRDR-CLI-0001",
                "LIMITS_UNAVAILABLE",
                "INTERNAL",
                format!("Failed loading snapshot limits: {err}"),
                "Verify the installed grdr binary is intact.",
                ExitStatusCode::NegativeAnswer,
            )
        })?
        .workspace_baseline;

    let store_dir = resolve_store_dir(args.state_dir.as_deref())?;
    let snapshot = find_session_snapshot(&store_dir, &args.session, limits.manifest_max_bytes)?;
    let excluded = DEFAULT_EXCLUDED.iter().map(|s| (*s).to_owned());
    let store = WorkspaceBaselineStore::open(&store_dir, limits, excluded)
        .map_err(baseline_err_to_restore)?;

    let mut froze_snapshot = false;
    if snapshot.lifecycle.is_recording() {
        match store.freeze(&snapshot.snapshot_id) {
            Ok(_) => froze_snapshot = true,
            Err(BaselineError::WrongState { actual, .. }) if actual != "recording" => {}
            Err(err) => return Err(baseline_err_to_restore(err)),
        }
    }

    let lifecycle = read_lifecycle(&snapshot.dir, limits.manifest_max_bytes)?;
    let manifest = read_manifest(&snapshot.dir, limits.manifest_max_bytes)?;
    let changed_keys: Vec<String> = lifecycle
        .changes()
        .map(|changes| changes.keys().cloned().collect())
        .unwrap_or_default();

    let (targets, skipped_paths) = match select_targets(
        &globs,
        &changed_keys,
        &manifest,
        &snapshot.snapshot_id,
        froze_snapshot,
    )? {
        TargetSelection::All => (Vec::new(), Vec::new()),
        TargetSelection::Selected {
            targets,
            skipped_paths,
        } => (targets, skipped_paths),
        TargetSelection::MatchedUnchanged {
            matched_count,
            skipped_paths,
        } => {
            return Ok(RestoreOutput {
                session_id: args.session.clone(),
                snapshot_id: snapshot.snapshot_id,
                receipt_id: None,
                receipt_path: None,
                froze_snapshot,
                snapshot_state: lifecycle.name().to_owned(),
                complete: true,
                restored: Vec::new(),
                unchanged: matched_count,
                changed_after_freeze: Vec::new(),
                not_restorable: Vec::new(),
                skipped_paths,
                verified_digest_sha256: String::new(),
            });
        }
    };

    let receipt = store
        .restore(&snapshot.snapshot_id, &targets)
        .map_err(baseline_err_to_restore)?;
    let receipt_path = store_dir
        .join(&snapshot.snapshot_id)
        .join(RESTORES_DIR)
        .join(format!("{}.json", receipt.receipt_id));
    let complete = receipt.is_complete();
    let snapshot_state = if complete && skipped_paths.is_empty() {
        "restored"
    } else {
        "partially_restored"
    };

    Ok(RestoreOutput {
        session_id: args.session.clone(),
        snapshot_id: receipt.snapshot_id,
        receipt_id: Some(receipt.receipt_id),
        receipt_path: Some(receipt_path.display().to_string()),
        froze_snapshot,
        snapshot_state: snapshot_state.to_owned(),
        complete,
        restored: receipt.restored,
        unchanged: receipt.unchanged,
        changed_after_freeze: receipt.changed_after_freeze,
        not_restorable: receipt.not_restorable,
        skipped_paths,
        verified_digest_sha256: receipt.verified_digest_sha256,
    })
}

fn parse_globs(raw_paths: &[String]) -> Result<Vec<PathGlob>, RestoreError> {
    let mut globs = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let parsed = PathGlob::parse(raw).map_err(|err| {
            cli_err(
                "GRDR-CLI-0001",
                "INVALID_PATH_PATTERN",
                "INVALID_ARGUMENT",
                format!("Invalid --path pattern: {}", err.message),
                "Use a relative glob pattern inside the workspace, such as `src/**/*.rs`.",
                ExitStatusCode::Usage,
            )
        })?;
        globs.push(parsed);
    }
    Ok(globs)
}

fn select_targets(
    globs: &[PathGlob],
    changed_keys: &[String],
    manifest: &DiskManifest,
    snapshot_id: &str,
    froze_snapshot: bool,
) -> Result<TargetSelection, RestoreError> {
    if globs.is_empty() {
        return Ok(TargetSelection::All);
    }
    let selected_changed: BTreeSet<String> = changed_keys
        .iter()
        .filter(|path| !has_excluded_component(path))
        .filter(|path| globs.iter().any(|glob| glob.matches(path)))
        .cloned()
        .collect();
    let skipped_paths: Vec<String> = changed_keys
        .iter()
        .filter(|path| !selected_changed.contains(path.as_str()))
        .cloned()
        .collect();
    if !selected_changed.is_empty() {
        return Ok(TargetSelection::Selected {
            targets: selected_changed.into_iter().collect(),
            skipped_paths,
        });
    }
    let matched_unchanged = manifest
        .files
        .keys()
        .filter(|path| !has_excluded_component(path))
        .filter(|path| globs.iter().any(|glob| glob.matches(path)))
        .count();
    if matched_unchanged > 0 {
        return Ok(TargetSelection::MatchedUnchanged {
            matched_count: u32::try_from(matched_unchanged).unwrap_or(u32::MAX),
            skipped_paths,
        });
    }
    let message = if froze_snapshot {
        format!(
            "Snapshot '{}' was frozen, and no files in the snapshot matched the requested --path pattern.",
            sanitize_untrusted_text(snapshot_id)
        )
    } else {
        "No files in the snapshot matched the requested --path pattern.".to_owned()
    };
    Err(cli_err(
        "GRDR-CLI-0001",
        "NO_MATCHING_PATHS",
        "NOT_FOUND",
        message,
        "Check the pattern against files recorded in the workspace snapshot.",
        ExitStatusCode::NegativeAnswer,
    ))
}

fn print_human_report(output: &RestoreOutput, plain: bool) {
    let term = TermKit::new(plain);
    println!("Session: {}", sanitize_untrusted_text(&output.session_id));
    let snapshot_label = if output.froze_snapshot {
        format!("{} (frozen now)", output.snapshot_id)
    } else {
        output.snapshot_id.clone()
    };
    println!("{}", term.kv("Snapshot", &snapshot_label));
    println!(
        "{}",
        term.kv("State", &output.snapshot_state.replace('_', " "))
    );
    println!(
        "{}",
        term.kv("Restored", &output.restored.len().to_string())
    );
    for entry in &output.restored {
        let action = match entry.action {
            RestoreAction::Rewritten => "rewritten",
            RestoreAction::Removed => "removed",
        };
        println!("  - {} ({action})", sanitize_untrusted_text(&entry.path));
    }
    println!("{}", term.kv("Unchanged", &output.unchanged.to_string()));
    println!(
        "{}",
        term.kv(
            "Changed later",
            &output.changed_after_freeze.len().to_string()
        )
    );
    for path in &output.changed_after_freeze {
        println!(
            "  - {} (left in place: changed after freeze)",
            sanitize_untrusted_text(path)
        );
    }
    println!(
        "{}",
        term.kv("Not restorable", &output.not_restorable.len().to_string())
    );
    for entry in &output.not_restorable {
        let reason = match entry.reason {
            NotRestorableReason::NoPriorContent => "no prior copy was saved",
            NotRestorableReason::TooLargeToKeep => "file is too large to keep a backup copy",
        };
        println!("  - {} ({reason})", sanitize_untrusted_text(&entry.path));
    }
    if !output.skipped_paths.is_empty() {
        println!(
            "{}",
            term.kv("Skipped", &output.skipped_paths.len().to_string())
        );
        for path in &output.skipped_paths {
            println!("  - {} (outside --path)", sanitize_untrusted_text(path));
        }
    }
    if let Some(receipt_path) = &output.receipt_path {
        println!("Receipt: {}", sanitize_untrusted_text(receipt_path));
    } else {
        println!("Receipt: (none written; matched files already match the snapshot)");
    }
}
