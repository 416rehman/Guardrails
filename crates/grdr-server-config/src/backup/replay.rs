// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The state-log: records of what must stay undone however far a backup is rolled back.
//! A restore applies every record it is given before the data directory is placed, so the
//! server never serves a restored state that lost an erasure.

use std::fs;
use std::path::Path;

use grdr_model::CodedError;
use grdr_schema::limits::ServerBackupLimits;
use serde::Deserialize;

use super::error::{CODE_BACKUP_REPLAY, io_error};

const ORG_DIR_PREFIX: &str = "org=";
const STATE_LOG_DIR: &str = "state-log";
const RECORD_EXTENSION: &str = "json";

/// One thing the state-log says happened.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateLogRecord {
    /// A session's content key was destroyed, so its content is erased.
    SessionContentKeyDestruction {
        organisation_id: String,
        root_session_id: String,
        reason: String,
        erased_at_ms: i64,
        destruction_record_id: String,
    },
}

/// Applies a record to the restored directory. The program that restores supplies it, because
/// what an erasure touches belongs to the event lake, a layer above this crate.
pub trait StateLogApplier {
    fn apply(&self, staged_dir: &Path, record: &StateLogRecord) -> Result<(), CodedError>;
}

/// State-log records to replay, from a directory laid out like the server's blob directory
/// (`org=<id>/state-log/<record>.json`), and what applies them.
pub struct StateLogReplay<'a> {
    pub source: &'a Path,
    pub applier: &'a dyn StateLogApplier,
}

pub(super) fn read_records(
    source: &Path,
    limits: &ServerBackupLimits,
) -> Result<Vec<StateLogRecord>, CodedError> {
    let mut records = Vec::new();
    for org_dir in sorted_children(source)? {
        let Some(org) = org_dir
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(ORG_DIR_PREFIX))
        else {
            continue;
        };
        let log_dir = org_dir.join(STATE_LOG_DIR);
        if !log_dir.is_dir() {
            continue;
        }
        for file in sorted_children(&log_dir)? {
            if file.extension().and_then(|ext| ext.to_str()) != Some(RECORD_EXTENSION) {
                continue;
            }
            if records.len() >= limits.max_state_log_records {
                return Err(replay_error(format!(
                    "The state-log holds more than {} records.",
                    limits.max_state_log_records
                )));
            }
            records.push(read_record(&file, org, limits)?);
        }
    }
    records.sort_by(|a, b| record_key(a).cmp(&record_key(b)));
    Ok(records)
}

fn record_key(record: &StateLogRecord) -> (i64, &str) {
    match record {
        StateLogRecord::SessionContentKeyDestruction {
            erased_at_ms,
            destruction_record_id,
            ..
        } => (*erased_at_ms, destruction_record_id),
    }
}

fn read_record(
    path: &Path,
    org: &str,
    limits: &ServerBackupLimits,
) -> Result<StateLogRecord, CodedError> {
    let meta = fs::metadata(path).map_err(|err| io_error("inspect", path, &err))?;
    let max = u64::try_from(limits.max_state_log_record_bytes).unwrap_or(u64::MAX);
    if meta.len() > max {
        return Err(replay_error(format!(
            "`{}` is larger than a state-log record may be.",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|err| io_error("read", path, &err))?;
    let record: StateLogRecord = serde_json::from_slice(&bytes).map_err(|err| {
        replay_error(format!(
            "`{}` is not a record this build can replay: {err}.",
            path.display()
        ))
    })?;
    let StateLogRecord::SessionContentKeyDestruction {
        organisation_id, ..
    } = &record;
    if organisation_id != org {
        return Err(replay_error(format!(
            "`{}` names organisation `{organisation_id}` but sits under `{org}`.",
            path.display()
        )));
    }
    Ok(record)
}

fn sorted_children(dir: &Path) -> Result<Vec<std::path::PathBuf>, CodedError> {
    let listing = fs::read_dir(dir).map_err(|err| io_error("list", dir, &err))?;
    let mut children = Vec::new();
    for item in listing {
        children.push(item.map_err(|err| io_error("list", dir, &err))?.path());
    }
    children.sort();
    Ok(children)
}

pub(super) fn replay_error(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_BACKUP_REPLAY,
        detail,
        "Fix or remove the state-log record, then run the restore again. Nothing was restored.",
    )
}
