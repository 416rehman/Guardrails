// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Backup, verify and restore of an embedded server's data directory.
//! `grdr server backup`, `verify` and `restore` and the operator's backup drill call this one
//! engine, so a drill exercises exactly what an operator runs.
//!
//! A backup is a folder: `manifest.json`, signed by the deployment key, and `parts/`, one
//! sealed file per entry. What is backed up comes from [`crate::state_layout`], not from a list
//! here.

mod create;
mod epoch;
mod error;
mod manifest;
mod parts;
mod replay;
mod restore;
mod seal;
mod secret;
mod snapshot;
mod source;
mod verify;

use grdr_model::CodedError;
use grdr_schema::limits::ServerBackupLimits;

pub use create::{BackupReceipt, CreateRequest, create_backup};
pub use epoch::read_epoch;
pub use error::{
    CODE_BACKUP_IO, CODE_BACKUP_MANIFEST, CODE_BACKUP_PASSPHRASE, CODE_BACKUP_PROFILE,
    CODE_BACKUP_REPLAY, CODE_BACKUP_SOURCE, CODE_BACKUP_STALE, CODE_BACKUP_TAMPERED,
    CODE_BACKUP_TARGET,
};
pub use manifest::{BackupProfile, Exclusion};
pub use replay::{StateLogApplier, StateLogRecord, StateLogReplay};
pub use restore::{RestoreReceipt, RestoreRequest, restore_backup};
pub use secret::BackupSecret;
pub use verify::{VerifyDepth, VerifyReport, verify_backup};

/// The bounds of this build, from `contracts/limits.toml`.
pub fn backup_limits() -> Result<ServerBackupLimits, CodedError> {
    grdr_schema::limits::embedded_limits()
        .map(|limits| limits.server.backup)
        .map_err(|err| error::limits_error(&err))
}

#[cfg(test)]
mod tests;
