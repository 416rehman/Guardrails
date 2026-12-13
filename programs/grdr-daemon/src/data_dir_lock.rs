// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Exclusive lock on the daemon data directory. The running daemon holds it for its whole life
//! and `--reset-state` takes it, so a reset never runs beside a daemon that would overwrite the
//! reset state with its in-memory trust at its next save.

use std::fs::{File, TryLockError};
use std::path::Path;

use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_store_local::fs_hardening::redact_path_label;

use crate::dir_guard::DirTrust;

const LOCK_FILE: &str = "daemon.lock";

/// Held until dropped.
#[derive(Debug)]
pub(crate) struct DataDirLock {
    file: File,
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

impl Drop for DataDirLock {
    fn drop(&mut self) {
        // Explicit unlock releases the open-file-description lock immediately even if a sibling
        // thread is between fork or posix_spawn and CLOEXEC close in a child process.
        if let Err(err) = self.file.unlock() {
            tracing::warn!(error = %err, "release daemon data directory lock");
        }
    }
}

/// Takes the lock without waiting. The data directory must already exist.
pub(crate) fn lock_data_dir(
    data_dir: &Path,
    trust: DirTrust,
) -> Result<DataDirLock, DataDirLockError> {
    let path = data_dir.join(LOCK_FILE);
    check_no_ancestor_symlinks(&path).map_err(|err| {
        DataDirLockError::Io(format!("unsafe {}: {err}", redact_path_label(&path)))
    })?;
    let file = open_nofollow_file(&path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(|err| DataDirLockError::Io(format!("open {}: {err}", redact_path_label(&path))))?;
    verify_open_file_trust(&file, trust == DirTrust::PrivilegedOwned).map_err(|err| {
        DataDirLockError::Io(format!("trust check {}: {err}", redact_path_label(&path)))
    })?;
    match file.try_lock() {
        Ok(()) => Ok(DataDirLock { file }),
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
        let first = lock_data_dir(&dir, DirTrust::UserOwned).unwrap();
        assert!(matches!(
            lock_data_dir(&dir, DirTrust::UserOwned),
            Err(DataDirLockError::Held)
        ));
        drop(first);
        assert!(lock_data_dir(&dir, DirTrust::UserOwned).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drop_unlocks_even_when_a_cloned_fd_remains_open() {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-data-dir-lock-dup-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let first = lock_data_dir(&dir, DirTrust::UserOwned).unwrap();
        let dup = first.file.try_clone().unwrap();
        drop(first);

        let second = lock_data_dir(&dir, DirTrust::UserOwned).unwrap();
        drop(dup);
        assert!(matches!(
            lock_data_dir(&dir, DirTrust::UserOwned),
            Err(DataDirLockError::Held)
        ));
        drop(second);
        assert!(lock_data_dir(&dir, DirTrust::UserOwned).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_non_regular_entry_at_the_lock_path_is_refused() {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-data-dir-lock-dir-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(dir.join(LOCK_FILE)).unwrap();
        assert!(matches!(
            lock_data_dir(&dir, DirTrust::UserOwned),
            Err(DataDirLockError::Io(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_or_world_writable_lock_file_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-data-dir-lock-unix-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("outside-target");
        std::os::unix::fs::symlink(&target, dir.join(LOCK_FILE)).unwrap();
        assert!(matches!(
            lock_data_dir(&dir, DirTrust::UserOwned),
            Err(DataDirLockError::Io(_))
        ));
        assert!(!target.exists(), "symlink target must not be created");

        std::fs::remove_file(dir.join(LOCK_FILE)).unwrap();
        std::fs::write(dir.join(LOCK_FILE), b"").unwrap();
        std::fs::set_permissions(dir.join(LOCK_FILE), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        assert!(matches!(
            lock_data_dir(&dir, DirTrust::UserOwned),
            Err(DataDirLockError::Io(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_broad_write_acl_lock_file_or_junction_ancestor_is_refused() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-data-dir-lock-win-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let dir = root.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join(LOCK_FILE);
        std::fs::write(&lock_path, b"").unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&lock_path)
            .arg("/grant")
            .arg("*S-1-1-0:W")
            .status()
            .unwrap();
        assert!(status.success(), "icacls /grant failed: {status}");
        assert!(matches!(
            lock_data_dir(&dir, DirTrust::UserOwned),
            Err(DataDirLockError::Io(_))
        ));

        let real_dir = root.join("real");
        let link_dir = root.join("link");
        std::fs::create_dir_all(&real_dir).unwrap();
        let mklink_status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_dir)
            .arg(&real_dir)
            .status()
            .unwrap();
        assert!(mklink_status.success(), "mklink /J failed: {mklink_status}");
        assert!(matches!(
            lock_data_dir(&link_dir, DirTrust::UserOwned),
            Err(DataDirLockError::Io(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
