// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Symlink-safe bounded filesystem helpers and `0600` private key storage for `grdr`.

#[path = "fs_safe_os.rs"]
mod os;

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use grdr_crypto::{CryptoError, SigningKeypair, fill_random};
use os::{
    apply_nofollow_flags, apply_private_append_flags, apply_private_rw_flags,
    apply_private_write_flags, clear_readonly_for_wipe, create_safe_dir, is_nofollow_open_error,
    is_os_root_alias, is_symlink_or_reparse, set_private_file_handle_mode,
    verify_same_file_identity,
};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FsSafeError {
    #[error("GRDR-FS-0001: I/O error on `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("GRDR-FS-0002: symlink or unsafe path component refused at `{0}`")]
    SymlinkForbidden(String),
    #[error("GRDR-FS-0003: file `{path}` violates size or permission policy: {detail}")]
    PolicyViolation { path: String, detail: String },
    #[error("GRDR-FS-0004: cryptographic key error on `{path}`: {detail}")]
    Crypto { path: String, detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirLockAccess {
    Exclusive,
    Shared,
}

pub struct StateDirLock {
    _file: fs::File,
}

pub fn path_exists_nofollow(path: &Path) -> Result<bool, FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_err(path, &err.to_string())),
    }
}

pub fn is_regular_file_nofollow(path: &Path) -> Result<bool, FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
            }
            Ok(meta.is_file())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_err(path, &err.to_string())),
    }
}

pub fn acquire_state_dir_lock(dir: &Path) -> Result<StateDirLock, FsSafeError> {
    acquire_dir_lock_file(dir, ".grdr-state.lock")
}

pub fn acquire_dir_lock_file(dir: &Path, lock_name: &str) -> Result<StateDirLock, FsSafeError> {
    acquire_dir_lock_with_access(dir, lock_name, DirLockAccess::Exclusive)
}

pub fn acquire_shared_dir_lock_file(
    dir: &Path,
    lock_name: &str,
) -> Result<StateDirLock, FsSafeError> {
    acquire_dir_lock_with_access(dir, lock_name, DirLockAccess::Shared)
}

fn acquire_dir_lock_with_access(
    dir: &Path,
    lock_name: &str,
    access: DirLockAccess,
) -> Result<StateDirLock, FsSafeError> {
    let mut comps = Path::new(lock_name).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(FsSafeError::SymlinkForbidden(lock_name.to_owned()));
    }
    ensure_safe_dir_all(dir, true)?;
    let lock_path = dir.join(lock_name);
    reject_symlinks_on_existing_prefixes(&lock_path)?;
    let pre_meta = match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(FsSafeError::SymlinkForbidden(
                    lock_path.display().to_string(),
                ));
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(io_err(&lock_path, &err.to_string())),
    };
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    apply_nofollow_flags(&mut opts);
    apply_private_rw_flags(&mut opts);
    let file = opts
        .open(&lock_path)
        .map_err(|e| io_err(&lock_path, &e.to_string()))?;
    let handle_meta = file
        .metadata()
        .map_err(|e| io_err(&lock_path, &e.to_string()))?;
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(
            lock_path.display().to_string(),
        ));
    }
    if let Some(pre) = &pre_meta {
        verify_same_file_identity(&lock_path, pre, &handle_meta)?;
    }
    set_private_file_handle_mode(&lock_path, &file)?;
    match access {
        DirLockAccess::Exclusive => file
            .lock()
            .map_err(|e| io_err(&lock_path, &format!("exclusive lock failed: {e}")))?,
        DirLockAccess::Shared => file
            .lock_shared()
            .map_err(|e| io_err(&lock_path, &format!("shared lock failed: {e}")))?,
    }
    Ok(StateDirLock { _file: file })
}

pub fn remove_dir_tree_nofollow(root: &Path) -> Result<(), FsSafeError> {
    remove_dir_tree_with_wipe(root, false)
}

pub fn secure_remove_dir_tree_nofollow(root: &Path) -> Result<(), FsSafeError> {
    remove_dir_tree_with_wipe(root, true)
}

fn remove_dir_tree_with_wipe(root: &Path, wipe_files: bool) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(root)?;
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_err(root, &err.to_string())),
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(FsSafeError::SymlinkForbidden(root.display().to_string()));
    }
    remove_dir_children_nofollow(root, wipe_files)?;
    fs::remove_dir(root).map_err(|e| io_err(root, &e.to_string()))
}

fn remove_dir_children_nofollow(dir: &Path, wipe_files: bool) -> Result<(), FsSafeError> {
    for entry in fs::read_dir(dir).map_err(|e| io_err(dir, &e.to_string()))? {
        let entry = entry.map_err(|e| io_err(dir, &e.to_string()))?;
        let child = entry.path();
        let meta = fs::symlink_metadata(&child).map_err(|e| io_err(&child, &e.to_string()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(FsSafeError::SymlinkForbidden(child.display().to_string()));
        }
        if meta.is_dir() {
            remove_dir_children_nofollow(&child, wipe_files)?;
            fs::remove_dir(&child).map_err(|e| io_err(&child, &e.to_string()))?;
        } else if wipe_files {
            secure_delete_file(&child)?;
        } else {
            fs::remove_file(&child).map_err(|e| io_err(&child, &e.to_string()))?;
        }
    }
    Ok(())
}

fn is_valid_os_root_alias_ancestor(acc: &Path, meta: &fs::Metadata, has_more: bool) -> bool {
    has_more && is_os_root_alias(acc, meta) && fs::metadata(acc).is_ok_and(|target| target.is_dir())
}

pub fn reject_symlinks_on_existing_prefixes(path: &Path) -> Result<(), FsSafeError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    let mut acc = PathBuf::new();
    let mut comps = path.components().peekable();
    while let Some(comp) = comps.next() {
        acc.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if is_valid_os_root_alias_ancestor(&acc, &meta, comps.peek().is_some()) {
                        continue;
                    }
                    return Err(FsSafeError::SymlinkForbidden(acc.display().to_string()));
                }
                if comps.peek().is_some() && !meta.is_dir() {
                    return Err(FsSafeError::SymlinkForbidden(acc.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(io_err(&acc, &err.to_string())),
        }
    }
    Ok(())
}

pub fn ensure_safe_dir_all(dir: &Path, private_mode: bool) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(dir)?;
    let mut acc = PathBuf::new();
    let mut comps = dir.components().peekable();
    while let Some(comp) = comps.next() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if is_valid_os_root_alias_ancestor(&acc, &meta, comps.peek().is_some()) {
                        continue;
                    }
                    return Err(FsSafeError::SymlinkForbidden(acc.display().to_string()));
                }
                if !meta.is_dir() {
                    return Err(FsSafeError::SymlinkForbidden(acc.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                create_safe_dir(&acc, private_mode)?;
            }
            Err(err) => return Err(io_err(&acc, &err.to_string())),
        }
    }
    Ok(())
}

/// Ensures `dir` exists without symlinks and restricts its permissions even if it pre-existed.
pub fn ensure_private_target_dir(dir: &Path) -> Result<(), FsSafeError> {
    ensure_safe_dir_all(dir, true)?;
    grdr_peer_os::fs_open::create_private_dir_all(dir)
        .map(|_| ())
        .map_err(|e| io_err(dir, &e.to_string()))
}

/// Creates a new owner-only file (`0600`, or a private DACL on Windows) without following links.
pub fn create_private_file(path: &Path) -> Result<fs::File, FsSafeError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    apply_nofollow_flags(&mut opts);
    apply_private_rw_flags(&mut opts);
    let file = opts.open(path).map_err(|e| io_err(path, &e.to_string()))?;
    set_private_file_handle_mode(path, &file)?;
    Ok(file)
}

/// Restricts an existing regular file to its owner and syncs it.
pub fn restrict_private_file(path: &Path) -> Result<(), FsSafeError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    apply_nofollow_flags(&mut opts);
    apply_private_rw_flags(&mut opts);
    let file = opts.open(path).map_err(|e| io_err(path, &e.to_string()))?;
    set_private_file_handle_mode(path, &file)?;
    file.sync_all().map_err(|e| io_err(path, &e.to_string()))
}

pub fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>, FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e.to_string()))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    if meta.len() > max_bytes {
        return Err(FsSafeError::PolicyViolation {
            path: path.display().to_string(),
            detail: format!("size {} exceeds bound {max_bytes}", meta.len()),
        });
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    apply_nofollow_flags(&mut open_opts);
    let file = open_opts
        .open(path)
        .map_err(|e| io_err(path, &e.to_string()))?;
    let handle_meta = file.metadata().map_err(|e| io_err(path, &e.to_string()))?;
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    verify_same_file_identity(path, &meta, &handle_meta)?;

    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| io_err(path, &e.to_string()))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        raw.zeroize();
        return Err(FsSafeError::PolicyViolation {
            path: path.display().to_string(),
            detail: format!("stream exceeds bound {max_bytes}"),
        });
    }
    Ok(raw)
}

pub fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<String, FsSafeError> {
    let raw = read_bounded_regular(path, max_bytes)?;
    String::from_utf8(raw).map_err(|e| {
        let mut bytes = e.into_bytes();
        bytes.zeroize();
        io_err(path, "invalid UTF-8")
    })
}

/// Appends `bytes` to a regular file without following links, then syncs it to disk.
pub fn append_regular_nofollow(path: &Path, bytes: &[u8]) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(io_err(path, &err.to_string())),
    };
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    apply_nofollow_flags(&mut opts);
    apply_private_append_flags(&mut opts);
    let mut file = opts.open(path).map_err(|e| io_err(path, &e.to_string()))?;
    let handle_meta = file.metadata().map_err(|e| io_err(path, &e.to_string()))?;
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    if let Some(pre) = &pre_meta {
        verify_same_file_identity(path, pre, &handle_meta)?;
    }
    set_private_file_handle_mode(path, &file)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(path, &e.to_string()))
}

pub fn atomic_write_bytes(
    dest: &Path,
    bytes: &[u8],
    private_mode: bool,
) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(dest)?;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_safe_dir_all(parent, private_mode)?;
    }
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(FsSafeError::SymlinkForbidden(dest.display().to_string()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(dest, &err.to_string())),
    }

    let tmp_path = unique_staging_path(dest)?;
    let write_res = (|| -> Result<(), FsSafeError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        if private_mode {
            apply_private_write_flags(&mut opts);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if private_mode { 0o600 } else { 0o644 });
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| io_err(&tmp_path, &e.to_string()))?;
        file.write_all(bytes)
            .map_err(|e| io_err(&tmp_path, &e.to_string()))?;
        if private_mode {
            set_private_file_handle_mode(&tmp_path, &file)?;
        }
        file.sync_all()
            .map_err(|e| io_err(&tmp_path, &e.to_string()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        if let Err(rm_err) = fs::remove_file(&tmp_path)
            && rm_err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(io_err(
                &tmp_path,
                &format!("{err}; staging cleanup failed: {rm_err}"),
            ));
        }
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        if let Err(rm_err) = fs::remove_file(&tmp_path)
            && rm_err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(io_err(
                dest,
                &format!("{err}; staging cleanup failed: {rm_err}"),
            ));
        }
        return Err(io_err(dest, &err.to_string()));
    }
    Ok(())
}

pub fn verify_regular_non_reparse(path: &Path) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e.to_string()))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    Ok(())
}

pub fn load_or_create_private_keypair(path: &Path) -> Result<SigningKeypair, FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    grdr_crypto::load_or_create_keypair(path).map_err(|err| match err {
        CryptoError::InsecurePermissions(detail) => {
            let lower = detail.to_ascii_lowercase();
            if lower.contains("symlink")
                || lower.contains("reparse")
                || lower.contains("parent-traversal")
                || lower.contains("non-regular")
                || lower.contains("directory")
                || lower.contains("non-disk")
            {
                FsSafeError::SymlinkForbidden(path.display().to_string())
            } else {
                FsSafeError::PolicyViolation {
                    path: path.display().to_string(),
                    detail,
                }
            }
        }
        CryptoError::Io(detail) => io_err(path, &detail),
        other => FsSafeError::Crypto {
            path: path.display().to_string(),
            detail: other.to_string(),
        },
    })
}

pub fn secure_delete_file(path: &Path) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e.to_string()))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    let len = usize::try_from(meta.len().min(1024 * 1024)).unwrap_or(1024);
    if len > 0 {
        let pre_write_meta = clear_readonly_for_wipe(path, &meta)?;
        let mut del_opts = OpenOptions::new();
        del_opts.write(true);
        apply_nofollow_flags(&mut del_opts);
        let mut file = match del_opts.open(path) {
            Ok(f) => f,
            Err(err) => {
                if is_nofollow_open_error(&err)
                    || fs::symlink_metadata(path)
                        .is_ok_and(|m| is_symlink_or_reparse(&m) || !m.is_file())
                {
                    return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
                }
                return Err(io_err(path, &err.to_string()));
            }
        };
        let handle_meta = file.metadata().map_err(|e| io_err(path, &e.to_string()))?;
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_file() {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
        verify_same_file_identity(path, &pre_write_meta, &handle_meta)?;
        let zeros = zeroize::Zeroizing::new(vec![0_u8; len]);
        file.write_all(&zeros)
            .map_err(|e| io_err(path, &e.to_string()))?;
        file.sync_all().map_err(|e| io_err(path, &e.to_string()))?;
    }
    fs::remove_file(path).map_err(|e| io_err(path, &e.to_string()))
}

fn unique_staging_path(dest: &Path) -> Result<PathBuf, FsSafeError> {
    let mut rnd = [0_u8; 8];
    fill_random(&mut rnd).map_err(|e| FsSafeError::Crypto {
        path: dest.display().to_string(),
        detail: e.to_string(),
    })?;
    let hex = grdr_crypto::sha256_hex(&rnd);
    let tag = hex.get(..12).unwrap_or("tmp");
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(dir.join(format!(".{file_name}.{tag}.tmp")))
}

pub(super) fn io_err(path: &Path, detail: &str) -> FsSafeError {
    FsSafeError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
pub(crate) use tests::private_test_base_dir;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn private_test_base_dir() -> PathBuf {
        #[cfg(unix)]
        {
            for key in ["XDG_RUNTIME_DIR", "HOME"] {
                if let Some(val) = std::env::var_os(key) {
                    let candidate = PathBuf::from(val);
                    if candidate.is_absolute()
                        && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                        && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                            .and_then(|dir| {
                                grdr_peer_os::fs_open::verify_open_dir_trust(
                                    &dir, &candidate, false,
                                )
                            })
                            .is_ok()
                    {
                        return candidate;
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            for key in ["LOCALAPPDATA", "USERPROFILE"] {
                if let Some(val) = std::env::var_os(key) {
                    let candidate = PathBuf::from(val);
                    if candidate.is_absolute() && candidate.is_dir() {
                        return candidate;
                    }
                }
            }
        }
        std::env::temp_dir()
    }

    #[test]
    fn private_keypair_writes_atomically_and_rejects_symlinks() {
        let dir =
            private_test_base_dir().join(format!("grdr-fs-{}", uuid::Uuid::now_v7().simple()));
        let key_path = dir.join("device.key");
        let kp1 = load_or_create_private_keypair(&key_path).unwrap();
        let kp2 = load_or_create_private_keypair(&key_path).unwrap();
        assert_eq!(kp1.key_id(), kp2.key_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_expected_macos_root_alias_targets() {
        assert!(os::is_expected_macos_root_alias_target(
            Path::new("/var"),
            Path::new("private/var")
        ));
        assert!(os::is_expected_macos_root_alias_target(
            Path::new("/var"),
            Path::new("/private/var")
        ));
        assert!(os::is_expected_macos_root_alias_target(
            Path::new("/tmp"),
            Path::new("private/tmp")
        ));
        assert!(os::is_expected_macos_root_alias_target(
            Path::new("/etc"),
            Path::new("/private/etc")
        ));
        assert!(!os::is_expected_macos_root_alias_target(
            Path::new("/var"),
            Path::new("/tmp/evil")
        ));
        assert!(!os::is_expected_macos_root_alias_target(
            Path::new("/var/folders"),
            Path::new("private/var")
        ));
        assert!(!os::is_expected_macos_root_alias_target(
            Path::new("var"),
            Path::new("private/var")
        ));
    }

    #[test]
    fn rejects_non_directory_ancestor_obstruction() {
        let base =
            std::env::temp_dir().join(format!("grdr-fs-file-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&base).unwrap();
        let file_blocker = base.join("blocker");
        fs::write(&file_blocker, b"data").unwrap();
        assert!(matches!(
            ensure_safe_dir_all(&file_blocker.join("nested"), true),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            atomic_write_bytes(&file_blocker.join("nested/k"), b"x", true),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        #[cfg(target_os = "macos")]
        {
            assert!(matches!(
                ensure_safe_dir_all(Path::new("/tmp"), true),
                Err(FsSafeError::SymlinkForbidden(_))
            ));
            assert!(matches!(
                reject_symlinks_on_existing_prefixes(Path::new("/var")),
                Err(FsSafeError::SymlinkForbidden(_))
            ));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_ancestors_leaf_and_dangling_targets() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("grdr-fs-sym-{}", uuid::Uuid::now_v7().simple()));
        let real_dir = base.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let real_file = base.join("real_file");
        fs::write(&real_file, b"keep").unwrap();

        let dir_link = base.join("dir_link");
        symlink(&real_dir, &dir_link).unwrap();
        assert!(matches!(
            ensure_safe_dir_all(&dir_link.join("nested"), true),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(!real_dir.join("nested").exists());
        assert!(matches!(
            atomic_write_bytes(&dir_link.join("nested/k"), b"x", true),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            read_bounded_regular(&dir_link.join("k"), 64),
            Err(FsSafeError::SymlinkForbidden(_))
        ));

        let leaf_link = base.join("leaf_link");
        symlink(&real_file, &leaf_link).unwrap();
        assert!(matches!(
            read_bounded_regular(&leaf_link, 64),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            atomic_write_bytes(&leaf_link, b"overwrite", true),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            load_or_create_private_keypair(&leaf_link),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            secure_delete_file(&leaf_link),
            Err(FsSafeError::SymlinkForbidden(_))
        ));

        let dangling_link = base.join("dangling_link");
        symlink(base.join("nonexistent"), &dangling_link).unwrap();
        assert!(matches!(
            atomic_write_bytes(&dangling_link, b"overwrite", true),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            load_or_create_private_keypair(&dangling_link),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        assert!(matches!(
            secure_delete_file(&dangling_link),
            Err(FsSafeError::SymlinkForbidden(_))
        ));

        assert_eq!(fs::read(&real_file).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn secure_delete_wipes_readonly_and_rejects_parent_dir() {
        let base =
            std::env::temp_dir().join(format!("grdr-fs-wipe-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&base).unwrap();
        let secret = base.join("token.secret");
        fs::write(&secret, b"super-secret-value").unwrap();
        assert!(matches!(
            reject_symlinks_on_existing_prefixes(&base.join("missing/../token.secret")),
            Err(FsSafeError::SymlinkForbidden(_))
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&secret, fs::Permissions::from_mode(0o400)).unwrap();
        }
        #[cfg(not(unix))]
        {
            let mut perms = fs::symlink_metadata(&secret).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(&secret, perms).unwrap();
        }
        secure_delete_file(&secret).unwrap();
        assert!(!secret.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
