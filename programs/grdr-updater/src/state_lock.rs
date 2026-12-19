// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The exclusive lock an updater holds on its state folder while it seals journals, so
//! uninstall never deletes the journal key under a running worker. The operating system
//! drops the lock when the process exits, however it exits.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use crate::error::UpdaterError;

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
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| UpdaterError::Io {
                detail: format!("open updater state lock: {e}"),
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
        std::fs::remove_file(&self.path).map_err(|e| UpdaterError::Io {
            detail: format!("remove updater state lock: {e}"),
        })
    }
}
