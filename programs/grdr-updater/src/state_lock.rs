// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The exclusive lock an updater holds on its state folder while it seals journals, so
//! uninstall never deletes the journal key under a running worker. The operating system
//! drops the lock when the process exits, however it exits.

use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};

use crate::error::UpdaterError;
use crate::fs_safe::ensure_not_symlink;

const LOCK_FILE: &str = "updater.lock";

/// Held for as long as the state folder is in use; dropping it releases the folder.
#[derive(Debug)]
pub struct StateLock {
    _file: File,
    path: PathBuf,
}

impl StateLock {
    /// Take the state folder's lock, or refuse while another updater holds it.
    pub fn acquire(state_root: &Path) -> Result<Self, UpdaterError> {
        let path = state_root.join(LOCK_FILE);
        let file =
            open_nofollow_file(&path, OpenNofollowAccess::ReadWriteCreate, 0o600).map_err(|e| {
                UpdaterError::PathUnsafe {
                    detail: format!("open updater state lock: {e}"),
                }
            })?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file, path }),
            Err(TryLockError::WouldBlock) => {
                let brand = grdr_schema::brand::embedded().map_err(|e| UpdaterError::Io {
                    detail: format!("read brand manifest: {e}"),
                })?;
                Err(UpdaterError::StateInUse {
                    detail: format!(
                        "stop the {} service and try again",
                        brand.identity.short_name
                    ),
                })
            }
            Err(TryLockError::Error(e)) => Err(UpdaterError::Io {
                detail: format!("lock updater state: {e}"),
            }),
        }
    }

    /// Delete the lock file while still holding it, for uninstall.
    pub fn remove(self) -> Result<(), UpdaterError> {
        ensure_not_symlink(&self.path)?;
        std::fs::remove_file(&self.path).map_err(|e| UpdaterError::Io {
            detail: format!("remove updater state lock: {e}"),
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::fs_safe::private_test_base_dir;

    #[test]
    fn acquire_rejects_symlinked_lock_file() {
        let dir = private_test_base_dir()
            .join(format!("grdr-lock-sym-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(LOCK_FILE)).unwrap();

        let err = StateLock::acquire(&dir)
            .err()
            .expect("symlinked updater.lock must be refused");
        assert_eq!(err.code(), "GRDR-UPDATER-0011");
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
