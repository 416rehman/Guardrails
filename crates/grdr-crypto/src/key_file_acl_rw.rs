// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-platform owner-only directory creation and private read-write file opening without
//! following symlinks or Windows reparse points.

use std::fs;
use std::path::{Component, Path};

use crate::CryptoError;
use crate::key_file_acl::{
    KeyFileScope, create_scoped_dir, ensure_private_parent_dir, is_symlink_or_reparse,
    reject_symlink_or_reparse_prefixes, validate_key_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateFileCreate {
    /// Open an existing owner-only regular file, or return `Ok(None)` if missing.
    ExistingOnly,
    /// Open an existing owner-only regular file or create missing parent directories and file with
    /// owner-only permissions.
    CreateIfMissing,
}

/// Validates that `path` and its existing ancestor prefixes contain no traversal or links.
pub fn check_private_file_path(path: &Path) -> Result<(), CryptoError> {
    validate_key_path(path)?;
    reject_symlink_or_reparse_prefixes(path)
}

fn check_private_dir_path(dir: &Path) -> Result<(), CryptoError> {
    if dir.as_os_str().is_empty() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing unsafe directory path {}",
            dir.display()
        )));
    }
    reject_symlink_or_reparse_prefixes(dir)
}

/// Creates `dir` with owner-only permissions (`0700` on Unix, protected owner-only DACL on
/// Windows), refusing symlinks, reparse points, and non-directories.
pub fn create_private_dir(dir: &Path, scope: KeyFileScope) -> Result<(), CryptoError> {
    check_private_dir_path(dir)?;
    create_scoped_dir(dir, scope)
}

/// Verifies that `dir` is an existing non-symlink directory owned by the caller with owner-only
/// permissions (`0700` on Unix, protected owner-only DACL on Windows).
pub fn verify_private_dir_permissions(dir: &Path, scope: KeyFileScope) -> Result<(), CryptoError> {
    check_private_dir_path(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let _ = scope;
        let lstat = fs::symlink_metadata(dir)
            .map_err(|e| CryptoError::Io(format!("stat {}: {e}", dir.display())))?;
        if lstat.file_type().is_symlink() || !lstat.is_dir() {
            return Err(CryptoError::InsecurePermissions(format!(
                "refusing symlink or non-directory {}",
                dir.display()
            )));
        }
        let expected_uid = crate::key_file_acl::current_euid();
        if lstat.uid() != expected_uid {
            return Err(CryptoError::InsecurePermissions(format!(
                "directory {} owned by uid {}, expected uid {}",
                dir.display(),
                lstat.uid(),
                expected_uid
            )));
        }
        let mode = lstat.permissions().mode() & 0o777;
        if (mode & crate::key_file_acl::UNIX_GROUP_OTHER_MASK) != 0 {
            return Err(CryptoError::InsecurePermissions(format!(
                "directory {} has mode {:04o}; expected owner-only (0700)",
                dir.display(),
                mode
            )));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::key_file_acl_win_sd::verify_private_dir_windows(dir, scope)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, scope);
        Err(CryptoError::Io(
            "directory permission enforcement is not supported on this OS".into(),
        ))
    }
}

/// Opens or creates an owner-only regular file for read/write access (such as an advisory lock
/// file) with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` / `FILE_FLAG_OPEN_REPARSE_POINT`, verifying
/// ancestor prefixes, handle metadata, file identity, and owner-only permissions.
pub fn open_private_rw_file(
    path: &Path,
    scope: KeyFileScope,
    create: PrivateFileCreate,
) -> Result<Option<fs::File>, CryptoError> {
    check_private_file_path(path)?;
    if create == PrivateFileCreate::CreateIfMissing
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_parent_dir(parent, scope)?;
    }
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(CryptoError::InsecurePermissions(format!(
                    "refusing symlink, reparse point, or non-regular file {}",
                    path.display()
                )));
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if create == PrivateFileCreate::ExistingOnly {
                return Ok(None);
            }
            None
        }
        Err(err) => return Err(CryptoError::Io(format!("stat {}: {err}", path.display()))),
    };
    #[cfg(unix)]
    let file = {
        let _ = scope;
        open_private_rw_unix(path, create, pre_meta.is_some())?
    };
    #[cfg(windows)]
    let file = crate::key_file_acl_win::open_private_rw_windows(path, scope, create)?;
    #[cfg(not(any(unix, windows)))]
    let file: Option<fs::File> = {
        let _ = (path, scope, create, pre_meta);
        return Err(CryptoError::Io(
            "key file permission enforcement is not supported on this OS".into(),
        ));
    };
    let Some(file) = file else {
        return Ok(None);
    };
    let fstat = file
        .metadata()
        .map_err(|e| CryptoError::Io(format!("fstat {}: {e}", path.display())))?;
    if is_symlink_or_reparse(&fstat) || !fstat.is_file() {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing non-regular file {}",
            path.display()
        )));
    }
    if let Some(pre) = &pre_meta {
        verify_same_file_identity(path, pre, &fstat)?;
    }
    #[cfg(unix)]
    verify_unix_rw_handle_owner_and_mode(path, &fstat)?;
    Ok(Some(file))
}

fn verify_same_file_identity(
    path: &Path,
    pre: &fs::Metadata,
    post: &fs::Metadata,
) -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(CryptoError::InsecurePermissions(format!(
                "refusing modified file {}",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if pre.len() != post.len()
            || pre.creation_time() != post.creation_time()
            || pre.last_write_time() != post.last_write_time()
            || pre.file_attributes() != post.file_attributes()
        {
            return Err(CryptoError::InsecurePermissions(format!(
                "refusing modified file {}",
                path.display()
            )));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if pre.len() != post.len() {
            return Err(CryptoError::InsecurePermissions(format!(
                "refusing modified file {}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_rw_handle_owner_and_mode(
    path: &Path,
    fstat: &fs::Metadata,
) -> Result<(), CryptoError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let expected_uid = crate::key_file_acl::current_euid();
    if fstat.uid() != expected_uid {
        return Err(CryptoError::InsecurePermissions(format!(
            "file {} owned by uid {}, expected uid {}",
            path.display(),
            fstat.uid(),
            expected_uid
        )));
    }
    let fmode = fstat.permissions().mode() & 0o777;
    if (fmode & crate::key_file_acl::UNIX_GROUP_OTHER_MASK) != 0 {
        return Err(CryptoError::InsecurePermissions(format!(
            "file {} has mode {:04o}; expected owner-only (0600)",
            path.display(),
            fmode
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn is_nofollow_unix_error(err: &std::io::Error) -> bool {
    let code = err.raw_os_error();
    if code == Some(libc::ELOOP) {
        return true;
    }
    #[cfg(target_os = "freebsd")]
    if code == Some(libc::EMLINK) {
        return true;
    }
    #[cfg(target_os = "netbsd")]
    if code == Some(libc::EFTYPE) {
        return true;
    }
    false
}

#[cfg(unix)]
fn open_private_rw_unix(
    path: &Path,
    create: PrivateFileCreate,
    pre_existed: bool,
) -> Result<Option<fs::File>, CryptoError> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if pre_existed {
        let lstat = fs::symlink_metadata(path)
            .map_err(|e| CryptoError::Io(format!("stat {}: {e}", path.display())))?;
        let lmode = lstat.permissions().mode() & 0o777;
        if (lmode & crate::key_file_acl::UNIX_GROUP_OTHER_MASK) != 0 {
            return Err(CryptoError::InsecurePermissions(format!(
                "file {} has mode {:04o}; expected owner-only (0600)",
                path.display(),
                lmode
            )));
        }
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    if create == PrivateFileCreate::CreateIfMissing {
        opts.create(true)
            .truncate(false)
            .mode(crate::key_file_acl::UNIX_OWNER_RW_MODE);
    }
    match opts.open(path) {
        Ok(f) => Ok(Some(f)),
        Err(err)
            if create == PrivateFileCreate::ExistingOnly
                && err.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(err) if is_nofollow_unix_error(&err) => Err(CryptoError::InsecurePermissions(format!(
            "refusing symlink file {}",
            path.display()
        ))),
        Err(err) => Err(CryptoError::Io(format!("open {}: {err}", path.display()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(label: &str) -> std::path::PathBuf {
        let nonce = crate::random_bytes_16().unwrap_or([5u8; 16]);
        std::env::temp_dir().join(format!(
            "grdr-key-rw-{label}-{}",
            crate::encode_lower_hex(&nonce)
        ))
    }

    #[test]
    fn create_private_dir_and_open_private_rw_file_enforce_permissions() {
        let base = test_dir("perms");
        let nested = base.join("nested");
        create_private_dir(&base, KeyFileScope::User).unwrap();
        create_private_dir(&nested, KeyFileScope::User).unwrap();
        verify_private_dir_permissions(&base, KeyFileScope::User).unwrap();
        verify_private_dir_permissions(&nested, KeyFileScope::User).unwrap();

        let missing = nested.join("missing.lock");
        assert!(
            open_private_rw_file(
                &missing,
                KeyFileScope::User,
                PrivateFileCreate::ExistingOnly
            )
            .unwrap()
            .is_none()
        );
        assert!(!missing.exists());

        let lock = nested.join("root.key.lock");
        let f1 = open_private_rw_file(
            &lock,
            KeyFileScope::User,
            PrivateFileCreate::CreateIfMissing,
        )
        .unwrap()
        .unwrap();
        drop(f1);
        crate::verify_key_file_permissions(&lock, KeyFileScope::User).unwrap();
        let f2 = open_private_rw_file(&lock, KeyFileScope::User, PrivateFileCreate::ExistingOnly)
            .unwrap()
            .unwrap();
        drop(f2);

        let _ = fs::remove_dir_all(&base);
    }
}
