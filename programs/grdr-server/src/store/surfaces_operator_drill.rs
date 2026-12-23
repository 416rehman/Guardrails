// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator's backup drill: a real backup of the server's data directory, restored into a
//! scratch folder and matched against the digests the backup recorded. It runs the same engine
//! as `grdr server backup` and `restore`, so a passed drill means that command works.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_proto::api::operator::BackupDrillRecord;
use grdr_proto::common::{ErrorClass, RevisionMeta};
use grdr_server_config::backup::{
    BackupSecret, CreateRequest, RestoreRequest, VerifyDepth, create_backup, restore_backup,
    verify_backup,
};
use grdr_server_config::state_layout::BACKUP_SCRATCH_DIR;
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use super::operator_realm::{OperatorAuditSpec, OperatorPrecondition, operator_state_revision};
use super::surfaces_operator_helpers::validate_operator_text_len;
use super::surfaces_operator_ops::drill_to_proto;
use super::surfaces_types::{BackupDrillStateRecord, DrillLifecycle};
use super::{AppState, StorageBackend};

const CODE_DRILL_UNAVAILABLE: &str = "GRDR-OPERATOR-0002";

/// What a drill measured about the backup it took and restored.
struct DrillMeasured {
    manifest_digest: String,
    files: usize,
    databases: usize,
    plain_bytes: u64,
    archive_bytes: u64,
}

impl DrillMeasured {
    fn summary(&self) -> String {
        format!(
            "Backed up {} files ({} bytes) into a {} byte archive, restored them into a scratch folder and matched every digest; {} databases passed SQLite's integrity check.",
            self.files, self.plain_bytes, self.archive_bytes, self.databases
        )
    }
}

impl AppState {
    pub async fn run_backup_drill(
        &self,
        kind: &str,
        note: Option<&str>,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(BackupDrillRecord, RevisionMeta), ApiError> {
        let now = Timestamp::now();
        let kind = match kind.trim().to_ascii_lowercase().as_str() {
            "backup" => "backup",
            "restore" => "restore",
            _ => {
                return Err(CodedError::new(
                    grdr_model::error::CODE_INVALID_INPUT,
                    format!("Unsupported drill kind `{kind}`."),
                    "Choose `backup` or `restore`.",
                )
                .into());
            }
        };
        let operator_note = self.operator_drill_note(note)?;
        let data_dir = drill_data_dir(&self.backend)?;
        let started = Instant::now();
        let drill_dir = data_dir.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            run_scratch_drill(&drill_dir, now.as_millisecond())
        })
        .await
        .unwrap_or_else(|err| {
            Err(CodedError::new(
                CODE_STORE_IO,
                format!("The drill task stopped: {err}"),
                "Run the drill again.",
            ))
        });
        let duration_ms = u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX);
        let (status, digest, files, databases, summary) = match &outcome {
            Ok(measured) => (
                DrillLifecycle::Passed,
                measured.manifest_digest.clone(),
                measured.files,
                measured.databases,
                measured.summary(),
            ),
            Err(err) => (
                DrillLifecycle::Failed,
                String::new(),
                0,
                0,
                format!("The drill failed: {} {}", err.code, err.message),
            ),
        };
        let max_drills = self.limits.server.operator.max_backup_drills;
        let note = join_note(
            &summary,
            operator_note.as_deref(),
            self.limits.server.operator.max_operator_note_chars,
        );
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        let mutated = self
            .operator_realm
            .mutate_with_audit(&self.operator_kv, precondition, |op| {
                let rec = BackupDrillStateRecord {
                    drill_id: format!("drill_{}", Uuid::now_v7().simple()),
                    kind: kind.to_owned(),
                    status,
                    snapshot_digest: digest.clone(),
                    record_count: u32::try_from(files).unwrap_or(u32::MAX),
                    verified_tables: u32::try_from(databases).unwrap_or(u32::MAX),
                    duration_ms,
                    executed_at: now.to_string(),
                    actor: auth.principal_id.clone(),
                    note: note.clone(),
                };
                op.drills.insert(0, rec.clone());
                op.drills.truncate(max_drills);
                let spec = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: "operator.drill.backup".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Completed {kind} drill {} ({} files, status={:?})",
                        rec.drill_id, rec.record_count, rec.status
                    )),
                    target: rec.drill_id.clone(),
                };
                Ok((rec, spec))
            })
            .await?;

        auth.mark_confirm_audit_recorded();
        Ok((
            drill_to_proto(&mutated.outcome),
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }

    /// The operator's note, checked before anything is measured so a bad request changes nothing.
    fn operator_drill_note(&self, note: Option<&str>) -> Result<Option<String>, CodedError> {
        let max = self.limits.server.operator.max_operator_note_chars;
        note.map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| validate_operator_text_len(&sanitize_inert_text(text), max, "note"))
            .transpose()
    }
}

/// The measured summary, then the operator's note, cut to the note limit.
fn join_note(summary: &str, note: Option<&str>, max_chars: usize) -> String {
    let joined = match note {
        Some(extra) => format!("{summary} {extra}"),
        None => summary.to_owned(),
    };
    joined.chars().take(max_chars).collect()
}

fn drill_data_dir(backend: &StorageBackend) -> Result<std::path::PathBuf, ApiError> {
    match backend {
        StorageBackend::Disk(dir) => Ok(dir.clone()),
        StorageBackend::Memory => Err(drill_unavailable(
            "This server keeps its data in memory only, so there is nothing to back up.",
            "Run the server with a data directory to drill its backups.",
        )),
        StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => Err(drill_unavailable(
            "Backup drills for the ha and distributed profiles are not available yet: their database and object store are backed up by their own archivers.",
            "Restore your PostgreSQL archive and object store versions into a scratch environment, as the backup guide describes.",
        )),
    }
}

fn drill_unavailable(message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_DRILL_UNAVAILABLE.into(),
        reason: "BACKUP_DRILL_UNAVAILABLE".into(),
        class: ErrorClass::Conflict,
        message: message.into(),
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

/// Backs up `data_dir` into a scratch folder under it, opens every file, restores into a second
/// scratch folder and deletes both. A scratch folder that cannot be deleted fails the drill:
/// it holds a plaintext copy of the server's keys.
fn run_scratch_drill(data_dir: &Path, now_ms: i64) -> Result<DrillMeasured, CodedError> {
    let scratch = data_dir
        .join(BACKUP_SCRATCH_DIR)
        .join(Uuid::now_v7().simple().to_string());
    let outcome = drill_in(data_dir, &scratch, now_ms);
    match fs::remove_dir_all(&scratch) {
        Ok(()) => outcome,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => outcome,
        Err(err) => Err(CodedError::new(
            CODE_STORE_IO,
            format!(
                "The drill's scratch folder `{}` could not be deleted: {err}",
                scratch.display()
            ),
            "Delete it by hand: it holds a plaintext copy of the server's keys.",
        )),
    }
}

fn drill_in(data_dir: &Path, scratch: &Path, now_ms: i64) -> Result<DrillMeasured, CodedError> {
    let secret = BackupSecret::generate()?;
    let set = scratch.join("set");
    let restored = scratch.join("restored");
    fs::create_dir_all(scratch).map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("The drill's scratch folder could not be made: {err}"),
            "Check the data directory's permissions and free space.",
        )
    })?;
    let backup = create_backup(&CreateRequest {
        data_dir,
        out_dir: &set,
        secret: &secret,
        now_ms,
    })?;
    verify_backup(&set, VerifyDepth::Contents(&secret))?;
    let restore = restore_backup(&RestoreRequest {
        from_dir: &set,
        data_dir: &restored,
        secret: &secret,
        now_ms,
        replay: None,
    })?;
    Ok(DrillMeasured {
        manifest_digest: backup.manifest_digest,
        files: restore.entries,
        databases: restore.databases_checked,
        plain_bytes: restore.plain_bytes,
        archive_bytes: backup.archive_bytes,
    })
}
