// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The exclusive lock a server process holds on its data or state directory for as long as
//! it runs. The operating system drops the lock when the process exits, however it exits,
//! so a crashed server never leaves the directory locked.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

use grdr_model::CodedError;

use crate::state_layout::SERVER_LOCK_FILE;

pub const CODE_DIR_IN_USE: &str = "GRDR-STORE-0006";
pub const CODE_DIR_LOCK_IO: &str = "GRDR-STORE-0007";

/// Held for the life of the server process; dropping it releases the directory.
#[derive(Debug)]
pub struct DirLock {
    _file: File,
}

impl DirLock {
    /// Takes the directory's lock, or refuses when another process holds it.
    pub fn acquire(dir: &Path) -> Result<Self, CodedError> {
        let file = open_lock_file(dir)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(in_use(dir)),
            Err(TryLockError::Error(err)) => Err(lock_io(dir, &err)),
        }
    }
}

/// Whether a running server holds the directory's lock. A directory without a lock file
/// has never been opened by a server that takes one, so nothing holds it.
pub fn dir_in_use(dir: &Path) -> Result<bool, CodedError> {
    if !dir.join(SERVER_LOCK_FILE).is_file() {
        return Ok(false);
    }
    let file = OpenOptions::new()
        .read(true)
        .open(dir.join(SERVER_LOCK_FILE))
        .map_err(|err| lock_io(dir, &err))?;
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(err)) => Err(lock_io(dir, &err)),
    }
}

fn open_lock_file(dir: &Path) -> Result<File, CodedError> {
    std::fs::create_dir_all(dir).map_err(|err| lock_io(dir, &err))?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(SERVER_LOCK_FILE))
        .map_err(|err| lock_io(dir, &err))
}

fn in_use(dir: &Path) -> CodedError {
    CodedError::new(
        CODE_DIR_IN_USE,
        format!(
            "Another server process is already using `{}`.",
            dir.display()
        ),
        "Stop the other server, or give this one its own data directory.",
    )
}

fn lock_io(dir: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_DIR_LOCK_IO,
        format!("Failed locking `{}`: {err}", dir.display()),
        "Check that the server can create and lock files in its data directory.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_lock_is_refused_until_the_first_is_dropped() {
        let dir = std::env::temp_dir().join(format!("grdr-dirlock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!dir_in_use(&dir).unwrap());
        let held = DirLock::acquire(&dir).unwrap();
        assert!(dir_in_use(&dir).unwrap());
        assert_eq!(DirLock::acquire(&dir).unwrap_err().code, CODE_DIR_IN_USE);
        drop(held);
        assert!(!dir_in_use(&dir).unwrap());
        let again = DirLock::acquire(&dir).unwrap();
        drop(again);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
