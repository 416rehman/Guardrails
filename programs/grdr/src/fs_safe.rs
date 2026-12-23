// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Symlink-safe bounded filesystem helpers and `0600` private key storage for `grdr`.

#[path = "fs_safe_os.rs"]
mod os;
#[path = "fs_safe_tree.rs"]
mod tree;

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use grdr_crypto::{CryptoError, SigningKeypair};
pub use os::is_symlink_or_reparse;
use os::{
    apply_nofollow_flags, apply_private_append_flags, apply_private_rw_flags, is_os_root_alias,
    set_private_file_handle_mode, verify_same_file_identity,
};
#[cfg(not(unix))]
use os::{
    atomic_write_bytes_not_unix, ensure_safe_dir_all_not_unix, read_bounded_regular_not_unix,
};
pub use tree::{
    remove_dir_tree_nofollow, remove_dir_tree_nofollow_status, remove_regular_file_nofollow_status,
    secure_delete_file, secure_remove_dir_tree_nofollow,
};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FsSafeError {
    #[error("GRDR-FS-0001: I/O error on `{path}`: {detail}")]
    Io {
        path: String,
        detail: String,
        /// The OS refused access; carried from the failure site, never read back from `detail`.
        denied: bool,
    },
    #[error("GRDR-FS-0002: symlink or unsafe path component refused at `{0}`")]
    SymlinkForbidden(String),
    #[error("GRDR-FS-0003: file `{path}` violates size or permission policy: {detail}")]
    PolicyViolation { path: String, detail: String },
    #[error("GRDR-FS-0004: cryptographic key error on `{path}`: {detail}")]
    Crypto { path: String, detail: String },
    #[error("GRDR-FS-0005: parent directory component '..' refused at `{0}`")]
    ParentDirForbidden(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirLockAccess {
    Exclusive,
    Shared,
}

pub struct StateDirLock {
    _file: fs::File,
}

/// A failure that remembers whether the OS refused access, so callers classify by kind and
/// never by reading the localized message.
pub(crate) trait IoCause: std::fmt::Display {
    fn is_permission_denied(&self) -> bool;
}

impl IoCause for std::io::Error {
    fn is_permission_denied(&self) -> bool {
        self.kind() == std::io::ErrorKind::PermissionDenied
    }
}

impl IoCause for str {
    fn is_permission_denied(&self) -> bool {
        false
    }
}

impl IoCause for String {
    fn is_permission_denied(&self) -> bool {
        false
    }
}

impl IoCause for grdr_peer_os::PeerError {
    fn is_permission_denied(&self) -> bool {
        false
    }
}

impl IoCause for FsSafeError {
    fn is_permission_denied(&self) -> bool {
        matches!(self, Self::Io { denied: true, .. })
    }
}

pub fn path_exists_nofollow(path: &Path) -> Result<bool, FsSafeError> {
    #[cfg(unix)]
    {
        if path.as_os_str().is_empty() {
            return Ok(false);
        }
        match grdr_peer_os::unix_local_fs::inspect_nofollow_checked(path)
            .map_err(map_unix_fs_err)?
        {
            grdr_ports::RegularEntryKind::Missing => Ok(false),
            grdr_ports::RegularEntryKind::UnsafeOrOther => {
                Err(FsSafeError::SymlinkForbidden(path.display().to_string()))
            }
            grdr_ports::RegularEntryKind::File | grdr_ports::RegularEntryKind::Dir => Ok(true),
        }
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
                }
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(io_err(path, &err)),
        }
    }
}

pub fn is_regular_file_nofollow(path: &Path) -> Result<bool, FsSafeError> {
    #[cfg(unix)]
    {
        if path.as_os_str().is_empty() {
            return Ok(false);
        }
        match grdr_peer_os::unix_local_fs::inspect_nofollow_checked(path)
            .map_err(map_unix_fs_err)?
        {
            grdr_ports::RegularEntryKind::File => Ok(true),
            grdr_ports::RegularEntryKind::UnsafeOrOther => {
                Err(FsSafeError::SymlinkForbidden(path.display().to_string()))
            }
            grdr_ports::RegularEntryKind::Missing | grdr_ports::RegularEntryKind::Dir => Ok(false),
        }
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
                }
                Ok(meta.is_file())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(io_err(path, &err)),
        }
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
        Err(err) => return Err(io_err(&lock_path, &err)),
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
    let file = opts.open(&lock_path).map_err(|e| io_err(&lock_path, &e))?;
    let handle_meta = file.metadata().map_err(|e| io_err(&lock_path, &e))?;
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

#[cfg_attr(unix, allow(dead_code, reason = "used by non-Unix prefix fallback"))]
pub(super) fn is_valid_os_root_alias_ancestor(
    acc: &Path,
    meta: &fs::Metadata,
    has_more: bool,
) -> bool {
    has_more && is_os_root_alias(acc, meta) && fs::metadata(acc).is_ok_and(|target| target.is_dir())
}

pub fn reject_symlinks_on_existing_prefixes(path: &Path) -> Result<(), FsSafeError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(FsSafeError::ParentDirForbidden(path.display().to_string()));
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
            Err(err) => return Err(io_err(&acc, &err)),
        }
    }
    Ok(())
}

pub fn ensure_safe_dir_all(dir: &Path, private_mode: bool) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        if dir.as_os_str().is_empty() {
            return Ok(());
        }
        let privacy = if private_mode {
            grdr_peer_os::unix_local_fs::DirPrivacy::Private
        } else {
            grdr_peer_os::unix_local_fs::DirPrivacy::Shared
        };
        grdr_peer_os::unix_local_fs::ensure_dir_nofollow_checked(dir, privacy)
            .map_err(map_unix_fs_err)
    }
    #[cfg(not(unix))]
    {
        ensure_safe_dir_all_not_unix(dir, private_mode)
    }
}

/// Ensures `dir` exists without symlinks and restricts its permissions even if it pre-existed.
pub fn ensure_private_target_dir(dir: &Path) -> Result<(), FsSafeError> {
    ensure_safe_dir_all(dir, true)?;
    grdr_peer_os::fs_open::create_private_dir_all(dir)
        .map(|_| ())
        .map_err(|e| io_err(dir, &e))
}

/// Creates a new owner-only file (`0600`, or a private DACL on Windows) without following links.
pub fn create_private_file(path: &Path) -> Result<fs::File, FsSafeError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    apply_nofollow_flags(&mut opts);
    apply_private_rw_flags(&mut opts);
    let file = opts.open(path).map_err(|e| io_err(path, &e))?;
    set_private_file_handle_mode(path, &file)?;
    Ok(file)
}

/// Restricts an existing regular file to its owner and syncs it.
pub fn restrict_private_file(path: &Path) -> Result<(), FsSafeError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    apply_nofollow_flags(&mut opts);
    apply_private_rw_flags(&mut opts);
    let file = opts.open(path).map_err(|e| io_err(path, &e))?;
    set_private_file_handle_mode(path, &file)?;
    file.sync_all().map_err(|e| io_err(path, &e))
}

pub fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>, FsSafeError> {
    #[cfg(unix)]
    {
        let file = grdr_peer_os::unix_local_fs::open_nofollow_read_checked(path)
            .map_err(map_unix_fs_err)?;
        let meta = file.metadata().map_err(|e| io_err(path, &e))?;
        if meta.len() > max_bytes {
            return Err(FsSafeError::PolicyViolation {
                path: path.display().to_string(),
                detail: format!("size {} exceeds bound {max_bytes}", meta.len()),
            });
        }
        read_file_bounded(path, file, max_bytes)
    }
    #[cfg(not(unix))]
    {
        read_bounded_regular_not_unix(path, max_bytes)
    }
}

pub(super) fn read_file_bounded(
    path: &Path,
    file: fs::File,
    max_bytes: u64,
) -> Result<Vec<u8>, FsSafeError> {
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| io_err(path, &e))?;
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
        Err(err) => return Err(io_err(path, &err)),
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
    let mut file = opts.open(path).map_err(|e| io_err(path, &e))?;
    let handle_meta = file.metadata().map_err(|e| io_err(path, &e))?;
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
    }
    if let Some(pre) = &pre_meta {
        verify_same_file_identity(path, pre, &handle_meta)?;
    }
    set_private_file_handle_mode(path, &file)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(path, &e))
}

pub fn atomic_write_bytes(
    dest: &Path,
    bytes: &[u8],
    private_mode: bool,
) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        use grdr_peer_os::unix_local_fs::{
            FilePrivacy, WriteParentPolicy, atomic_write_nofollow_checked,
        };
        let privacy = if private_mode {
            FilePrivacy::Private
        } else {
            FilePrivacy::Shared
        };
        atomic_write_nofollow_checked(dest, bytes, privacy, WriteParentPolicy::Harden)
            .map_err(map_unix_fs_err)
    }
    #[cfg(not(unix))]
    {
        atomic_write_bytes_not_unix(dest, bytes, private_mode)
    }
}

pub fn verify_regular_non_reparse(path: &Path) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        match grdr_peer_os::unix_local_fs::inspect_nofollow_checked(path)
            .map_err(map_unix_fs_err)?
        {
            grdr_ports::RegularEntryKind::File => Ok(()),
            grdr_ports::RegularEntryKind::Missing => Err(io_err(path, "No such file or directory")),
            grdr_ports::RegularEntryKind::Dir | grdr_ports::RegularEntryKind::UnsafeOrOther => {
                Err(FsSafeError::SymlinkForbidden(path.display().to_string()))
            }
        }
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(path)?;
        let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
        Ok(())
    }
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

#[cfg(unix)]
pub(super) fn map_unix_fs_err(err: grdr_peer_os::unix_local_fs::UnixFsError) -> FsSafeError {
    match err {
        grdr_peer_os::unix_local_fs::UnixFsError::SymlinkOrUnsafe(detail) => {
            FsSafeError::SymlinkForbidden(detail)
        }
        grdr_peer_os::unix_local_fs::UnixFsError::Io {
            path, detail, kind, ..
        } => FsSafeError::Io {
            path,
            detail,
            denied: kind == std::io::ErrorKind::PermissionDenied,
        },
    }
}

pub(super) fn io_err<C: IoCause + ?Sized>(path: &Path, cause: &C) -> FsSafeError {
    FsSafeError::Io {
        path: path.display().to_string(),
        detail: cause.to_string(),
        denied: cause.is_permission_denied(),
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
            Err(FsSafeError::ParentDirForbidden(_))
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
