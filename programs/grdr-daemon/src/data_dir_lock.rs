// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Exclusive lock on the daemon data directory. The running daemon holds it for its whole life
//! and `--reset-state` takes it, so a reset never runs beside a daemon that would overwrite the
//! reset state with its in-memory trust at its next save.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

use grdr_store_local::fs_hardening::redact_path_label;

const LOCK_FILE: &str = "daemon.lock";

/// Held until dropped.
#[derive(Debug)]
pub(crate) struct DataDirLock {
    _file: File,
}

#[derive(Debug)]
pub(crate) enum DataDirLockError {
    /// Another process (a running daemon or a reset) holds the lock.
    Held,
    Io(String),
}

impl std::fmt::Display for DataDirLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held => f.write_str("another grdr-daemon process is using this data directory"),
            Self::Io(detail) => f.write_str(detail),
        }
    }
}

/// Takes the lock without waiting. The data directory must already exist.
pub(crate) fn lock_data_dir(data_dir: &Path) -> Result<DataDirLock, DataDirLockError> {
    let path = data_dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|err| DataDirLockError::Io(format!("open {}: {err}", redact_path_label(&path))))?;
    match file.try_lock() {
        Ok(()) => Ok(DataDirLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(DataDirLockError::Held),
        Err(TryLockError::Error(err)) => Err(DataDirLockError::Io(format!(
            "lock {}: {err}",
            redact_path_label(&path)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_is_refused_until_the_first_drops() {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-data-dir-lock-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let first = lock_data_dir(&dir).unwrap();
        assert!(matches!(lock_data_dir(&dir), Err(DataDirLockError::Held)));
        drop(first);
        assert!(lock_data_dir(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
