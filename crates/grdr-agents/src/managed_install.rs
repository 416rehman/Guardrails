// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use grdr_crypto::sha256_hex;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_file, open_nofollow_file_for_managed_stage, sync_parent_dir,
    verify_open_file_trust,
};
use grdr_ports::{LocalFsPort, RegularEntryKind};
use serde::{Deserialize, Serialize};

use crate::install_entries::MAX_CONFIG_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedInstallOutcome {
    Installed,
    Reconciled,
    Unchanged,
    ExternalOwner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedTrustMode {
    Protected,
    CurrentUserForTest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingPerms {
    Ready,
    #[cfg(unix)]
    RepairedInPlace,
    MustReplace,
}

#[derive(Deserialize, Serialize)]
struct JournalEntry {
    path: PathBuf,
    sha256: String,
}

/// Reconcile one target after the caller has verified both parent directory chains.
pub fn reconcile_managed_hook(
    path: &Path,
    journal_dir: &Path,
    contents: &str,
    fs: &dyn LocalFsPort,
) -> Result<ManagedInstallOutcome, String> {
    reconcile_managed_hook_with_trust(path, journal_dir, contents, ManagedTrustMode::Protected, fs)
}

pub fn reconcile_managed_hook_with_trust(
    path: &Path,
    journal_dir: &Path,
    contents: &str,
    trust: ManagedTrustMode,
    fs: &dyn LocalFsPort,
) -> Result<ManagedInstallOutcome, String> {
    let protected = matches!(trust, ManagedTrustMode::Protected);
    fs.check_no_ancestor_symlinks(path).map_err(managed_error)?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| managed_error("managed settings path requires a parent directory"))?;
    let leaf = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| managed_error("managed settings path requires a UTF-8 filename"))?;

    let path_hash = sha256_hex(path.as_os_str().as_encoded_bytes());
    let journal_path = journal_dir.join(format!("{path_hash}.json"));
    let lock_path = journal_dir.join(format!("{path_hash}.lock"));
    let lock = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(managed_error)?;
    lock.lock().map_err(managed_error)?;

    let prior_journal_bytes = read_regular(&journal_path, fs)?;
    let journal = prior_journal_bytes
        .as_deref()
        .map(|raw| {
            serde_json::from_slice::<JournalEntry>(raw)
                .map_err(|_| managed_error("managed settings journal is invalid"))
        })
        .transpose()?;
    if journal.as_ref().is_some_and(|entry| entry.path != path) {
        return Err(managed_error(
            "managed settings journal does not match the target",
        ));
    }

    let target_sha256 = sha256_hex(contents.as_bytes());
    if let Some(outcome) = inspect_existing_target(
        path,
        journal.as_ref(),
        &journal_path,
        &target_sha256,
        protected,
        fs,
    )? {
        return Ok(outcome);
    }

    let tmp_path = parent.join(format!(
        ".{leaf}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::now_v7().simple()
    ));
    if let Err(err) = stage_managed_file(&tmp_path, contents.as_bytes(), protected) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let journal_updated =
        write_journal_if_changed(&journal_path, path, journal.as_ref(), &target_sha256, fs);
    let journal_written = match journal_updated {
        Ok(written) => written,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        if journal_written {
            rollback_journal(&journal_path, prior_journal_bytes.as_deref(), fs);
        }
        return Err(managed_error(format!(
            "failed committing {}: {err}",
            path.display()
        )));
    }
    sync_parent_dir(parent).map_err(managed_error)?;

    Ok(if journal.is_some() {
        ManagedInstallOutcome::Reconciled
    } else {
        ManagedInstallOutcome::Installed
    })
}

fn inspect_existing_target(
    path: &Path,
    journal: Option<&JournalEntry>,
    journal_path: &Path,
    target_sha256: &str,
    protected: bool,
    fs: &dyn LocalFsPort,
) -> Result<Option<ManagedInstallOutcome>, String> {
    match fs.inspect_nofollow(path).map_err(managed_error)? {
        RegularEntryKind::Missing => return Ok(None),
        RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => {
            return Err(managed_error("managed settings must be a regular file"));
        }
        RegularEntryKind::File => {}
    }

    let existing_file =
        open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o644).map_err(managed_error)?;
    let existing_bytes = read_bounded_handle(&existing_file, path)?;
    if journal.is_none() {
        return Ok(Some(ManagedInstallOutcome::ExternalOwner));
    }
    if sha256_hex(&existing_bytes) != target_sha256
        || verify_open_file_trust(&existing_file, protected).is_err()
    {
        return Ok(None);
    }

    match check_or_repair_existing_permissions(&existing_file)? {
        ExistingPerms::Ready => {
            write_journal_if_changed(journal_path, path, journal, target_sha256, fs)?;
            Ok(Some(ManagedInstallOutcome::Unchanged))
        }
        #[cfg(unix)]
        ExistingPerms::RepairedInPlace => {
            write_journal_if_changed(journal_path, path, journal, target_sha256, fs)?;
            Ok(Some(ManagedInstallOutcome::Reconciled))
        }
        ExistingPerms::MustReplace => Ok(None),
    }
}

fn stage_managed_file(tmp_path: &Path, bytes: &[u8], protected: bool) -> Result<(), String> {
    let mut tmp =
        open_nofollow_file_for_managed_stage(tmp_path, 0o644, protected).map_err(managed_error)?;
    tmp.write_all(bytes).map_err(managed_error)?;
    apply_staged_permissions(&tmp, protected)?;
    tmp.sync_all().map_err(managed_error)?;
    verify_open_file_trust(&tmp, protected).map_err(managed_error)?;
    verify_staged_readability(&tmp)?;
    Ok(())
}

#[cfg(unix)]
fn apply_staged_permissions(file: &File, _protected: bool) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(managed_error)
}

#[cfg(windows)]
fn apply_staged_permissions(file: &File, protected: bool) -> Result<(), String> {
    grdr_peer_os::fs_open::apply_windows_managed_file_dacl(file, protected).map_err(managed_error)
}

#[cfg(not(any(unix, windows)))]
fn apply_staged_permissions(_file: &File, _protected: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn verify_staged_readability(file: &File) -> Result<(), String> {
    if !grdr_peer_os::fs_open::verify_windows_managed_file_readable(file).map_err(managed_error)? {
        return Err(managed_error(
            "staged managed settings file is not readable by interactive users",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn verify_staged_readability(_file: &File) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn check_or_repair_existing_permissions(file: &File) -> Result<ExistingPerms, String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = file.metadata().map_err(managed_error)?;
    if meta.nlink() != 1 {
        return Ok(ExistingPerms::MustReplace);
    }
    if meta.permissions().mode() & 0o7777 == 0o644 {
        return Ok(ExistingPerms::Ready);
    }
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(managed_error)?;
    Ok(ExistingPerms::RepairedInPlace)
}

#[cfg(windows)]
fn check_or_repair_existing_permissions(file: &File) -> Result<ExistingPerms, String> {
    if grdr_peer_os::fs_open::verify_windows_managed_file_readable(file).map_err(managed_error)? {
        Ok(ExistingPerms::Ready)
    } else {
        Ok(ExistingPerms::MustReplace)
    }
}

#[cfg(not(any(unix, windows)))]
fn check_or_repair_existing_permissions(_file: &File) -> Result<ExistingPerms, String> {
    Ok(ExistingPerms::Ready)
}

fn write_journal_if_changed(
    journal_path: &Path,
    target_path: &Path,
    existing: Option<&JournalEntry>,
    target_sha256: &str,
    fs: &dyn LocalFsPort,
) -> Result<bool, String> {
    if existing.is_some_and(|entry| entry.sha256 == target_sha256) {
        return Ok(false);
    }
    let entry = JournalEntry {
        path: target_path.to_path_buf(),
        sha256: target_sha256.to_owned(),
    };
    let encoded = serde_json::to_vec(&entry)
        .map_err(|_| managed_error("cannot serialize managed settings journal"))?;
    fs.atomic_write_nofollow(journal_path, &encoded, true)
        .map_err(managed_error)?;
    Ok(true)
}

fn rollback_journal(journal_path: &Path, prior_bytes: Option<&[u8]>, fs: &dyn LocalFsPort) {
    match prior_bytes {
        Some(prior) => {
            let _ = fs.atomic_write_nofollow(journal_path, prior, true);
        }
        None => {
            let _ = fs.remove_regular_file_nofollow(journal_path);
        }
    }
}

fn read_bounded_handle(file: &File, path: &Path) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let cap = MAX_CONFIG_BYTES.saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|err| managed_error(format!("{}: {err}", path.display())))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(managed_error(format!(
            "file {} exceeds maximum {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_regular(path: &Path, fs: &dyn LocalFsPort) -> Result<Option<Vec<u8>>, String> {
    match fs.inspect_nofollow(path).map_err(managed_error)? {
        RegularEntryKind::Missing => Ok(None),
        RegularEntryKind::File => fs
            .read_bounded_regular_bytes(path, MAX_CONFIG_BYTES)
            .map(Some)
            .map_err(managed_error),
        RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => {
            Err(managed_error("managed settings must be a regular file"))
        }
    }
}

fn managed_error(message: impl std::fmt::Display) -> String {
    format!("GRDR-AGENTS-0006: {message}")
}
