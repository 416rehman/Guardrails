// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr server backup`, `verify` and `restore`: thin commands over the engine in
//! `grdr_server_config::backup`, which the operator's backup drill runs as well.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use jiff::Timestamp;
use serde::Serialize;

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use grdr_server_config::backup::{
    BackupReceipt, BackupSecret, CODE_BACKUP_PASSPHRASE, CODE_BACKUP_PROFILE, CODE_BACKUP_SOURCE,
    CreateRequest, RestoreReceipt, RestoreRequest, StateLogReplay, VerifyDepth, VerifyReport,
    backup_limits, create_backup, restore_backup, verify_backup,
};
use grdr_server_config::{BOOT_CONFIG_PATH_ENV, BootSettings};

use crate::fs_safe::read_bounded_regular;
use crate::server_backup_replay::LakeErasureReplay;
use crate::server_preflight::boot::verify_boot_file_trust;

/// Holds the backup passphrase when `--passphrase-file` is not given. Never a flag, so it does
/// not show in a process list.
pub const PASSPHRASE_ENV: &str = "GRDR_BACKUP_PASSPHRASE";

#[derive(Debug, Args)]
pub struct BackupArgs {
    /// The server's boot configuration; its data directory is used unless --data-dir is given.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,

    /// The embedded server's data directory. The server may keep running.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// The folder to write the backup into. It must be empty or not exist yet, and sit outside
    /// the data directory, on another disk if you can.
    #[arg(long)]
    out: PathBuf,

    #[command(flatten)]
    passphrase: PassphraseArgs,

    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The backup folder.
    #[arg(long)]
    from: PathBuf,

    #[command(flatten)]
    passphrase: PassphraseArgs,

    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The backup folder.
    #[arg(long)]
    from: PathBuf,

    /// The server's boot configuration; its data directory is used unless --data-dir is given.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,

    /// The data directory to rebuild. It must be empty or not exist yet.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// A newer state-log to replay, laid out like the server's blob directory
    /// (`org=<id>/state-log/`), so erasures made after the backup stay erased. Required when
    /// the backup is older than the erasure ceiling.
    #[arg(long)]
    state_log: Option<PathBuf>,

    #[command(flatten)]
    passphrase: PassphraseArgs,

    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct PassphraseArgs {
    /// A file holding the backup passphrase on its first line. Without it the passphrase is
    /// read from the GRDR_BACKUP_PASSPHRASE environment variable.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct BackupReport<'a> {
    backup_id: &'a str,
    folder: String,
    manifest_digest: &'a str,
    created_at_ms: i64,
    server_epoch: u64,
    files: usize,
    plain_bytes: u64,
    archive_bytes: u64,
    left_out: Vec<LeftOut<'a>>,
}

#[derive(Debug, Serialize)]
struct LeftOut<'a> {
    name: &'a str,
    reason: &'a str,
}

#[derive(Debug, Serialize)]
struct VerifyOutput {
    backup_id: String,
    manifest_digest: String,
    signer_key_id: String,
    created_at_ms: i64,
    server_epoch: u64,
    files: usize,
    plain_bytes: u64,
    archive_bytes: u64,
    contents_checked: bool,
}

#[derive(Debug, Serialize)]
struct RestoreOutput {
    backup_id: String,
    manifest_digest: String,
    data_dir: String,
    files: usize,
    plain_bytes: u64,
    previous_epoch: u64,
    new_epoch: u64,
    replayed_records: usize,
}

pub fn run_backup(args: &BackupArgs) -> ExitCode {
    report(|| {
        let data_dir = resolve_data_dir(args.data_dir.as_deref(), args.config.as_deref())?;
        let secret = require_secret(&args.passphrase)?;
        let receipt = create_backup(&CreateRequest {
            data_dir: &data_dir,
            out_dir: &args.out,
            secret: &secret,
            now_ms: now_ms(),
        })?;
        Ok(backup_output(&receipt, &args.out, args.json))
    })
}

pub fn run_verify(args: &VerifyArgs) -> ExitCode {
    report(|| {
        let secret = optional_secret(&args.passphrase)?;
        let depth = match &secret {
            Some(secret) => VerifyDepth::Contents(secret),
            None => VerifyDepth::Structure,
        };
        let verified = verify_backup(&args.from, depth)?;
        Ok(verify_output(verified, args.json))
    })
}

pub fn run_restore(args: &RestoreArgs) -> ExitCode {
    report(|| {
        let data_dir = resolve_data_dir(args.data_dir.as_deref(), args.config.as_deref())?;
        let secret = require_secret(&args.passphrase)?;
        let applier = LakeErasureReplay;
        let replay = args.state_log.as_deref().map(|source| StateLogReplay {
            source,
            applier: &applier,
        });
        let receipt = restore_backup(&RestoreRequest {
            from_dir: &args.from,
            data_dir: &data_dir,
            secret: &secret,
            now_ms: now_ms(),
            replay,
        })?;
        Ok(restore_output(&receipt, &data_dir, args.json))
    })
}

/// Prints a command's result, or its coded error, and turns that into the exit code.
fn report(run: impl FnOnce() -> Result<String, CodedError>) -> ExitCode {
    match run() {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{} (next: {})", err, err.next_step);
            ExitCode::FAILURE
        }
    }
}

fn now_ms() -> i64 {
    Timestamp::now().as_millisecond()
}

fn backup_output(receipt: &BackupReceipt, out: &Path, json: bool) -> String {
    if json {
        return to_json(&BackupReport {
            backup_id: &receipt.backup_id,
            folder: out.display().to_string(),
            manifest_digest: &receipt.manifest_digest,
            created_at_ms: receipt.created_at_ms,
            server_epoch: receipt.server_epoch,
            files: receipt.entries,
            plain_bytes: receipt.plain_bytes,
            archive_bytes: receipt.archive_bytes,
            left_out: receipt
                .excluded
                .iter()
                .map(|e| LeftOut {
                    name: &e.name,
                    reason: &e.reason,
                })
                .collect(),
        });
    }
    let mut lines = vec![
        format!("Backup {} written to {}.", receipt.backup_id, out.display()),
        format!(
            "{} files, {} bytes, sealed into {} bytes. Server epoch {}.",
            receipt.entries, receipt.plain_bytes, receipt.archive_bytes, receipt.server_epoch
        ),
    ];
    lines.extend(
        receipt
            .excluded
            .iter()
            .map(|item| format!("Left out: {} ({}).", item.name, item.reason)),
    );
    lines.push(
        "Keep the passphrase apart from the backup; without it the backup cannot be restored."
            .to_owned(),
    );
    lines.push(format!(
        "Check it with: grdr server verify --from {}",
        out.display()
    ));
    lines.join("\n")
}

fn verify_output(report: VerifyReport, json: bool) -> String {
    if json {
        return to_json(&VerifyOutput {
            backup_id: report.backup_id,
            manifest_digest: report.manifest_digest,
            signer_key_id: report.signer_key_id,
            created_at_ms: report.created_at_ms,
            server_epoch: report.server_epoch,
            files: report.entries,
            plain_bytes: report.plain_bytes,
            archive_bytes: report.archive_bytes,
            contents_checked: report.contents_checked,
        });
    }
    let depth = if report.contents_checked {
        "Every file was opened and matches its recorded digest."
    } else {
        "The signature and every sealed part check out. Give the passphrase to also open every file."
    };
    format!(
        "Backup {} is intact: {} files, signed by key {}, server epoch {}.\n{depth}",
        report.backup_id, report.entries, report.signer_key_id, report.server_epoch
    )
}

fn restore_output(receipt: &RestoreReceipt, data_dir: &Path, json: bool) -> String {
    if json {
        return to_json(&RestoreOutput {
            backup_id: receipt.backup_id.clone(),
            manifest_digest: receipt.manifest_digest.clone(),
            data_dir: data_dir.display().to_string(),
            files: receipt.entries,
            plain_bytes: receipt.plain_bytes,
            previous_epoch: receipt.previous_epoch,
            new_epoch: receipt.new_epoch,
            replayed_records: receipt.replayed_records,
        });
    }
    format!(
        "Backup {} restored into {}: {} files, {} bytes.\nServer epoch raised from {} to {}; {} state-log records replayed.\nStart the server on this directory.",
        receipt.backup_id,
        data_dir.display(),
        receipt.entries,
        receipt.plain_bytes,
        receipt.previous_epoch,
        receipt.new_epoch,
        receipt.replayed_records
    )
}

fn to_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value)
        .unwrap_or_else(|err| format!("{{\"error\":\"the report could not be encoded: {err}\"}}"))
}

fn require_secret(args: &PassphraseArgs) -> Result<BackupSecret, CodedError> {
    optional_secret(args)?.ok_or_else(|| {
        CodedError::new(
            CODE_BACKUP_PASSPHRASE,
            "No passphrase was given.",
            format!("Set {PASSPHRASE_ENV}, or pass --passphrase-file <file>."),
        )
    })
}

fn optional_secret(args: &PassphraseArgs) -> Result<Option<BackupSecret>, CodedError> {
    let limits = backup_limits()?;
    let raw = match &args.passphrase_file {
        Some(path) => Some(read_passphrase_file(path, limits.passphrase_max_bytes)?),
        None => std::env::var(PASSPHRASE_ENV).ok(),
    };
    raw.map(|text| BackupSecret::from_passphrase(first_line(&text), &limits))
        .transpose()
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default()
}

fn read_passphrase_file(path: &Path, max_bytes: usize) -> Result<String, CodedError> {
    let bytes = read_bounded_regular(path, u64::try_from(max_bytes).unwrap_or(u64::MAX)).map_err(
        |err| {
            CodedError::new(
                CODE_BACKUP_PASSPHRASE,
                format!("The passphrase file could not be read: {err}"),
                "Check the path and that the file is yours alone to read.",
            )
        },
    )?;
    String::from_utf8(bytes).map_err(|_| {
        CodedError::new(
            CODE_BACKUP_PASSPHRASE,
            "The passphrase file is not text.",
            "Write the passphrase as plain text on the first line.",
        )
    })
}

/// The embedded server's data directory, from `--data-dir` or the boot configuration.
fn resolve_data_dir(data_dir: Option<&Path>, config: Option<&Path>) -> Result<PathBuf, CodedError> {
    if let Some(dir) = data_dir {
        return Ok(dir.to_path_buf());
    }
    let env = |name: &str| std::env::var(name).ok();
    let settings = BootSettings::load_installed(config, &env, &verify_boot_file_trust)?;
    let boot = settings.resolve()?;
    match (boot.profile, boot.data_dir) {
        (ProfileKind::Embedded, Some(dir)) => Ok(dir),
        (ProfileKind::Embedded, None) => Err(CodedError::new(
            CODE_BACKUP_SOURCE,
            "The boot configuration names no data directory.",
            "Set server.data_dir in the boot configuration, or pass --data-dir.",
        )),
        (ProfileKind::Ha | ProfileKind::Distributed, _) => Err(CodedError::new(
            CODE_BACKUP_PROFILE,
            "This build backs up an embedded server's data directory. The ha and distributed profiles are not covered yet.",
            "Back up PostgreSQL with its own archiver, and the object store with its versioning, as docs/product/operate/backup-and-restore.md describes.",
        )),
    }
}

#[cfg(test)]
#[path = "server_backup_tests.rs"]
mod tests;
