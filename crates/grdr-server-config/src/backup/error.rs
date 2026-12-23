// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_model::CodedError;

/// The data directory is not an embedded server's, or lacks what a backup needs.
pub const CODE_BACKUP_SOURCE: &str = "GRDR-BACKUP-0001";
/// A file could not be read, written or moved.
pub const CODE_BACKUP_IO: &str = "GRDR-BACKUP-0002";
/// The passphrase is missing, too short or does not open this backup.
pub const CODE_BACKUP_PASSPHRASE: &str = "GRDR-BACKUP-0003";
/// The manifest is unreadable, from another format, or its signature does not verify.
pub const CODE_BACKUP_MANIFEST: &str = "GRDR-BACKUP-0004";
/// A part is missing, altered, truncated or does not match the manifest.
pub const CODE_BACKUP_TAMPERED: &str = "GRDR-BACKUP-0005";
/// The restore target already holds files.
pub const CODE_BACKUP_TARGET: &str = "GRDR-BACKUP-0006";
/// The backup is older than the erasure ceiling and no newer state-log was given.
pub const CODE_BACKUP_STALE: &str = "GRDR-BACKUP-0007";
/// A state-log record could not be read or replayed.
pub const CODE_BACKUP_REPLAY: &str = "GRDR-BACKUP-0008";
/// The server runs a profile whose backup this build does not provide.
pub const CODE_BACKUP_PROFILE: &str = "GRDR-BACKUP-0009";

pub(super) fn io_error(action: &str, path: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_BACKUP_IO,
        format!("Failed to {action} `{}`: {err}", path.display()),
        "Check the path, its permissions and the free space, then run the command again.",
    )
}

pub(super) fn sqlite_error(action: &str, path: &Path, err: &rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_BACKUP_IO,
        format!(
            "Failed to {action} the database `{}`: {err}",
            path.display()
        ),
        "Check that the file is a server database and is not damaged.",
    )
}

pub(super) fn manifest_error(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_BACKUP_MANIFEST,
        detail,
        "Use the manifest.json the backup wrote, or take a new backup.",
    )
}

pub(super) fn tampered(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_BACKUP_TAMPERED,
        detail,
        "Do not restore this copy. Use another backup, or take a new one.",
    )
}

pub(super) fn limits_error(err: &impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_BACKUP_SOURCE,
        format!("The operational limits failed to load: {err}"),
        "Reinstall from a release with a valid limits file.",
    )
}
