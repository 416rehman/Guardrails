// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-platform owner-only key file creation and permission verification.

use std::fs;
use std::path::Path;

use zeroize::Zeroizing;

use crate::CryptoError;

/// Default upper bound on key files (aligned with `contracts/limits.toml` `airgap.max_key_file_bytes`).
pub const MAX_KEY_FILE_BYTES: usize = 4096;

#[cfg(unix)]
pub(crate) const UNIX_OWNER_RW_MODE: u32 = 0o600;
#[cfg(unix)]
const UNIX_OWNER_DIR_MODE: u32 = 0o700;
#[cfg(unix)]
pub(crate) const UNIX_GROUP_OTHER_MASK: u32 = 0o077;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileScope {
    User,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    Written,
    AlreadyExists,
}

#[cfg(unix)]
struct TempFileCleanup<'a> {
    path: &'a Path,
    armed: bool,
}

#[cfg(unix)]
impl<'a> TempFileCleanup<'a> {
    fn armed(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

#[cfg(unix)]
impl Drop for TempFileCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

pub(crate) fn validate_key_path(path: &Path) -> Result<(), CryptoError> {
    if path.as_os_str().is_empty() {
        return Err(CryptoError::InsecurePermissions(
            "key file path cannot be empty".into(),
        ));
    }
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\.\")
        || raw.starts_with(r"\\?\")
        || raw.starts_with("//./")
        || raw.starts_with("//?/")
    {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing device or verbatim namespace key file path {}",
            path.display()
        )));
    }
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(CryptoError::InsecurePermissions(format!(
                    "refusing parent-traversal key file path {}",
                    path.display()
                )));
            }
            std::path::Component::Prefix(prefix) => {
                use std::path::Prefix;
                if matches!(
                    prefix.kind(),
                    Prefix::Verbatim(_)
                        | Prefix::VerbatimUNC(_, _)
                        | Prefix::VerbatimDisk(_)
                        | Prefix::DeviceNS(_)
                ) {
                    return Err(CryptoError::InsecurePermissions(format!(
                        "refusing verbatim or device prefix key file path {}",
                        path.display()
                    )));
                }
            }
            std::path::Component::Normal(seg) => {
                if seg.to_string_lossy().contains(':') {
                    return Err(CryptoError::InsecurePermissions(format!(
                        "refusing colon or alternate data stream in key file path {}",
                        path.display()
                    )));
                }
            }
            std::path::Component::RootDir | std::path::Component::CurDir => {}
        }
    }
    Ok(())
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    false
}

#[cfg(any(target_os = "macos", test))]
fn is_expected_macos_root_alias_target(path: &Path, target: &Path) -> bool {
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/var"), Some("private/var" | "/private/var"))
            | (Some("/tmp"), Some("private/tmp" | "/private/tmp"))
            | (Some("/etc"), Some("private/etc" | "/private/etc"))
    )
}

fn is_macos_root_alias(path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt as _;
        meta.uid() == 0
            && fs::read_link(path)
                .is_ok_and(|target| is_expected_macos_root_alias_target(path, &target))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, meta);
        false
    }
}

pub(crate) fn reject_symlink_or_reparse_prefixes(path: &Path) -> Result<(), CryptoError> {
    walk_path_prefixes(path, None)
}

pub(crate) fn ensure_private_parent_dir(
    parent: &Path,
    scope: KeyFileScope,
) -> Result<(), CryptoError> {
    walk_path_prefixes(parent, Some(scope))
}

fn walk_path_prefixes(
    path: &Path,
    create_missing_scope: Option<KeyFileScope>,
) -> Result<(), CryptoError> {
    let mut acc = std::path::PathBuf::new();
    let mut comps = path.components().peekable();
    while let Some(comp) = comps.next() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            std::path::Component::Prefix(_)
                | std::path::Component::RootDir
                | std::path::Component::CurDir
        ) {
            continue;
        }
        let is_ancestor = comps.peek().is_some() || create_missing_scope.is_some();
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if is_ancestor
                        && is_macos_root_alias(&acc, &meta)
                        && fs::metadata(&acc).is_ok_and(|target| target.is_dir())
                    {
                        continue;
                    }
                    return Err(CryptoError::InsecurePermissions(format!(
                        "refusing symlink or reparse component {}",
                        acc.display()
                    )));
                }
                if is_ancestor && !meta.is_dir() {
                    return Err(CryptoError::InsecurePermissions(format!(
                        "refusing non-directory ancestor {}",
                        acc.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(scope) = create_missing_scope else {
                    break;
                };
                create_scoped_dir(&acc, scope)?;
            }
            Err(err) => {
                return Err(CryptoError::Io(format!("stat {}: {err}", acc.display())));
            }
        }
    }
    Ok(())
}

pub(crate) fn create_scoped_dir(dir: &Path, scope: KeyFileScope) -> Result<(), CryptoError> {
    let res = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let _ = scope;
            fs::DirBuilder::new().mode(UNIX_OWNER_DIR_MODE).create(dir)
        }
        #[cfg(windows)]
        {
            crate::key_file_acl_win::create_scoped_dir_windows(dir, scope)?
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = scope;
            fs::create_dir(dir)
        }
    };
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)
                .map_err(|e| CryptoError::Io(format!("stat {}: {e}", dir.display())))?;
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(CryptoError::InsecurePermissions(format!(
                    "refusing non-directory or reparse parent {}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(CryptoError::Io(format!("create {}: {err}", dir.display()))),
    }
}

pub fn read_verified_key_bytes(
    path: &Path,
    max_bytes: usize,
    scope: KeyFileScope,
) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
    validate_key_path(path)?;
    reject_symlink_or_reparse_prefixes(path)?;
    #[cfg(unix)]
    {
        let _ = scope;
        read_verified_unix(path, max_bytes)
    }
    #[cfg(windows)]
    {
        crate::key_file_acl_win::read_verified_windows(path, max_bytes, scope)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, max_bytes, scope);
        Err(CryptoError::Io(
            "key file permission enforcement is not supported on this OS".into(),
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParentDirPolicy {
    Ensure,
    RequireExisting,
}

pub fn write_private_key_bytes(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
) -> Result<(), CryptoError> {
    write_private_key_bytes_with_policy(path, content, scope, overwrite, ParentDirPolicy::Ensure)
}

/// Writes private key bytes atomically only when the parent directory already exists, refusing
/// symlink/reparse components and never creating a missing directory.
pub fn write_private_key_bytes_existing_dir(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
) -> Result<(), CryptoError> {
    write_private_key_bytes_with_policy(
        path,
        content,
        scope,
        overwrite,
        ParentDirPolicy::RequireExisting,
    )
}

fn write_private_key_bytes_with_policy(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
    parent_policy: ParentDirPolicy,
) -> Result<(), CryptoError> {
    let outcome =
        write_private_key_bytes_inner_with_policy(path, content, scope, overwrite, parent_policy)?;
    if outcome == WriteOutcome::AlreadyExists && !overwrite {
        return Err(CryptoError::Io(format!(
            "key file already exists at {}",
            path.display()
        )));
    }
    Ok(())
}

/// Write private key bytes atomically without overwriting an existing file.
///
/// Returns `Ok(true)` if written, or `Ok(false)` if another writer created the file first.
/// Callers reloading after `Ok(false)` must read via `read_verified_key_bytes` so ACL checks run.
pub fn write_private_key_bytes_no_clobber(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
) -> Result<bool, CryptoError> {
    Ok(write_private_key_bytes_inner(path, content, scope, false)? == WriteOutcome::Written)
}

pub fn verify_key_file_permissions(path: &Path, scope: KeyFileScope) -> Result<(), CryptoError> {
    match read_verified_key_bytes(path, MAX_KEY_FILE_BYTES, scope)? {
        Some(_) => Ok(()),
        None => Err(CryptoError::Io(format!(
            "key file does not exist at {}",
            path.display()
        ))),
    }
}

pub(crate) fn write_private_key_bytes_inner(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
) -> Result<WriteOutcome, CryptoError> {
    write_private_key_bytes_inner_with_policy(
        path,
        content,
        scope,
        overwrite,
        ParentDirPolicy::Ensure,
    )
}

fn write_private_key_bytes_inner_with_policy(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
    parent_policy: ParentDirPolicy,
) -> Result<WriteOutcome, CryptoError> {
    validate_key_path(path)?;
    reject_symlink_or_reparse_prefixes(path)?;
    #[cfg(unix)]
    {
        write_private_unix(path, content, scope, overwrite, parent_policy)
    }
    #[cfg(windows)]
    {
        crate::key_file_acl_win::write_private_windows(
            path,
            content,
            scope,
            overwrite,
            parent_policy,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, content, scope, overwrite, parent_policy);
        Err(CryptoError::Io(
            "key file permission enforcement is not supported on this OS".into(),
        ))
    }
}

pub(crate) fn unique_temp_path(target: &Path) -> Result<std::path::PathBuf, CryptoError> {
    let nonce = crate::random_bytes_16()?;
    let suffix = crate::encode_lower_hex(&nonce);
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("signing");
    let pid = std::process::id();
    let tmp_name = format!(".{file_name}.tmp.{pid}.{suffix}");
    Ok(match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    })
}

#[cfg(unix)]
pub(crate) fn current_euid() -> u32 {
    #[allow(
        unsafe_code,
        reason = "geteuid takes no pointers and returns effective UID."
    )]
    // SAFETY: libc::geteuid takes no arguments and cannot fail or dereference memory.
    unsafe {
        libc::geteuid()
    }
}

#[cfg(unix)]
fn read_verified_unix(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let lstat = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CryptoError::Io(format!("stat {}: {err}", path.display()))),
    };
    if lstat.file_type().is_symlink() || !lstat.is_file() {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing symlink or non-regular key file {}",
            path.display()
        )));
    }
    let lmode = lstat.permissions().mode() & 0o777;
    if (lmode & UNIX_GROUP_OTHER_MASK) != 0 {
        return Err(CryptoError::InsecurePermissions(format!(
            "key file {} has mode {:04o}; expected owner-only (0600)",
            path.display(),
            lmode
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CryptoError::Io(format!("open {}: {err}", path.display())));
        }
    };
    let fstat = file
        .metadata()
        .map_err(|e| CryptoError::Io(format!("fstat {}: {e}", path.display())))?;
    if !fstat.is_file() || fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing modified or non-regular key file {}",
            path.display()
        )));
    }
    let expected_uid = current_euid();
    if fstat.uid() != expected_uid {
        return Err(CryptoError::InsecurePermissions(format!(
            "key file {} owned by uid {}, expected uid {}",
            path.display(),
            fstat.uid(),
            expected_uid
        )));
    }
    let fmode = fstat.permissions().mode() & 0o777;
    if (fmode & UNIX_GROUP_OTHER_MASK) != 0 {
        return Err(CryptoError::InsecurePermissions(format!(
            "key file {} has mode {:04o}; expected owner-only (0600)",
            path.display(),
            fmode
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if fstat.len() > max_u64 {
        return Err(CryptoError::Io(format!(
            "key file {} exceeds max size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    let read_cap = max_u64.saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(read_cap)
        .read_to_end(&mut buf)
        .map_err(|e| CryptoError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(CryptoError::Io(format!(
            "key file {} exceeds max size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    Ok(Some(buf))
}

#[cfg(unix)]
fn write_private_unix(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
    parent_policy: ParentDirPolicy,
) -> Result<WriteOutcome, CryptoError> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if parent_policy == ParentDirPolicy::Ensure
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_parent_dir(parent, scope)?;
    }
    let tmp = unique_temp_path(path)?;
    let _cleanup = TempFileCleanup::armed(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(UNIX_OWNER_RW_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| CryptoError::Io(format!("create {}: {e}", tmp.display())))?;
    let fstat = file
        .metadata()
        .map_err(|e| CryptoError::Io(format!("fstat {}: {e}", tmp.display())))?;
    if (fstat.permissions().mode() & UNIX_GROUP_OTHER_MASK) != 0 {
        file.set_permissions(fs::Permissions::from_mode(UNIX_OWNER_RW_MODE))
            .map_err(|e| CryptoError::Io(format!("chmod {}: {e}", tmp.display())))?;
    }
    file.write_all(content)
        .map_err(|e| CryptoError::Io(format!("write {}: {e}", tmp.display())))?;
    file.sync_all()
        .map_err(|e| CryptoError::Io(format!("sync {}: {e}", tmp.display())))?;
    drop(file);
    if overwrite {
        fs::rename(&tmp, path)
            .map_err(|e| CryptoError::Io(format!("rename {}: {e}", path.display())))?;
        return Ok(WriteOutcome::Written);
    }
    match fs::hard_link(&tmp, path) {
        Ok(()) => Ok(WriteOutcome::Written),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(WriteOutcome::AlreadyExists)
        }
        Err(_) => write_exclusive_no_clobber_unix(path, content),
    }
}

#[cfg(unix)]
fn write_exclusive_no_clobber_unix(
    path: &Path,
    content: &[u8],
) -> Result<WriteOutcome, CryptoError> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let mut opts = fs::OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(UNIX_OWNER_RW_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(WriteOutcome::AlreadyExists);
        }
        Err(err) => {
            return Err(CryptoError::Io(format!("create {}: {err}", path.display())));
        }
    };
    let mut partial_cleanup = TempFileCleanup::armed(path);
    let fstat = file
        .metadata()
        .map_err(|e| CryptoError::Io(format!("fstat {}: {e}", path.display())))?;
    if (fstat.permissions().mode() & UNIX_GROUP_OTHER_MASK) != 0 {
        file.set_permissions(fs::Permissions::from_mode(UNIX_OWNER_RW_MODE))
            .map_err(|e| CryptoError::Io(format!("chmod {}: {e}", path.display())))?;
    }
    file.write_all(content)
        .map_err(|e| CryptoError::Io(format!("write {}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| CryptoError::Io(format!("sync {}: {e}", path.display())))?;
    partial_cleanup.disarm();
    Ok(WriteOutcome::Written)
}

#[cfg(test)]
mod tests {
    use std::fs;

    #[cfg(unix)]
    use crate::load_or_create_keypair;
    use crate::{SigningKeypair, load_or_create_keypair_with_scope};

    use super::*;

    fn test_dir(label: &str) -> std::path::PathBuf {
        let nonce = crate::random_bytes_16().unwrap_or([7u8; 16]);
        let hex = crate::encode_lower_hex(&nonce);
        std::env::temp_dir().join(format!("grdr-key-acl-{label}-{hex}"))
    }

    #[cfg(unix)]
    #[test]
    fn unix_key_file_enforces_0600_and_refuses_wider_modes_and_symlinks() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = test_dir("unix");
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("device.key");
        let kp1 = load_or_create_keypair(&key_path).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        for wide in [0o640u32, 0o644, 0o604, 0o660, 0o755] {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(wide)).unwrap();
            let Err(err) = load_or_create_keypair(&key_path) else {
                panic!("expected refusal for mode {wide:04o}");
            };
            assert_eq!(
                err.code(),
                crate::CODE_CRYPTO_INSECURE_PERMISSIONS,
                "expected refusal for mode {wide:04o}, got {err}"
            );
        }

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let kp2 = load_or_create_keypair(&key_path).unwrap();
        assert_eq!(kp1.key_id(), kp2.key_id());

        let sym_path = dir.join("link.key");
        std::os::unix::fs::symlink(&key_path, &sym_path).unwrap();
        let Err(sym_err) = load_or_create_keypair(&sym_path) else {
            panic!("expected refusal for symlinked key file");
        };
        assert_eq!(sym_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_creation_does_not_overwrite_valid_key() {
        let dir = test_dir("no-clobber");
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("race.key");
        let kp1 = SigningKeypair::generate().unwrap();
        let kp2 = SigningKeypair::generate().unwrap();
        assert_eq!(
            write_private_key_bytes_inner(
                &key_path,
                kp1.seed_b64().as_bytes(),
                KeyFileScope::User,
                false,
            )
            .unwrap(),
            WriteOutcome::Written
        );
        assert_eq!(
            write_private_key_bytes_inner(
                &key_path,
                kp2.seed_b64().as_bytes(),
                KeyFileScope::User,
                false,
            )
            .unwrap(),
            WriteOutcome::AlreadyExists
        );
        let loaded = load_or_create_keypair_with_scope(&key_path, KeyFileScope::User).unwrap();
        assert_eq!(loaded.key_id(), kp1.key_id());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_empty_parent_traversal_win32_ns_and_ads_key_paths() {
        let dir = test_dir("traversal");
        let traversal = dir.join("..").join("escape.key");
        let err = read_verified_key_bytes(&traversal, MAX_KEY_FILE_BYTES, KeyFileScope::User)
            .unwrap_err();
        assert_eq!(err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);

        let empty = std::path::Path::new("");
        let empty_err =
            write_private_key_bytes_no_clobber(empty, b"secret", KeyFileScope::User).unwrap_err();
        assert_eq!(empty_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);

        for bad in [
            r"\\.\pipe\key.pem",
            r"\\?\C:\temp\key.pem",
            "//./pipe/key.pem",
            "//?/C:/temp/key.pem",
        ] {
            let ns_err =
                read_verified_key_bytes(Path::new(bad), MAX_KEY_FILE_BYTES, KeyFileScope::User)
                    .unwrap_err();
            assert_eq!(
                ns_err.code(),
                crate::CODE_CRYPTO_INSECURE_PERMISSIONS,
                "expected refusal for {bad}"
            );
        }

        let ads = dir.join("device.key:secret_stream");
        let ads_err =
            write_private_key_bytes_no_clobber(&ads, b"secret", KeyFileScope::User).unwrap_err();
        assert_eq!(ads_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);

        assert!(is_expected_macos_root_alias_target(
            Path::new("/tmp"),
            Path::new("private/tmp")
        ));
        assert!(!is_expected_macos_root_alias_target(
            Path::new("/Users"),
            Path::new("/tmp")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_ancestor_and_sets_0700_on_new_private_dirs() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = test_dir("sym-ancestor");
        let real_sub = dir.join("real");
        fs::create_dir_all(&real_sub).unwrap();
        let sym_sub = dir.join("linkdir");
        std::os::unix::fs::symlink(&real_sub, &sym_sub).unwrap();
        let err = write_private_key_bytes_no_clobber(
            &sym_sub.join("device.key"),
            b"secret",
            KeyFileScope::User,
        )
        .unwrap_err();
        assert_eq!(err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);

        for (label, scope) in [
            ("user", KeyFileScope::User),
            ("prot", KeyFileScope::Protected),
        ] {
            let nested = dir.join(label).join("inner");
            let nested_key = nested.join("device.key");
            assert!(write_private_key_bytes_no_clobber(&nested_key, b"secret", scope).unwrap());
            let outer_mode = fs::metadata(dir.join(label)).unwrap().permissions().mode() & 0o777;
            let inner_mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(outer_mode, 0o700);
            assert_eq!(inner_mode, 0o700);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_private_key_file_refuses_symlinks_and_directories() {
        let dir = test_dir("delete-check");
        fs::create_dir_all(&dir).unwrap();
        let subdir = dir.join("nested");
        fs::create_dir_all(&subdir).unwrap();
        let dir_err = crate::delete_private_key_file(&subdir).unwrap_err();
        assert_eq!(dir_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);
        assert!(subdir.exists());

        let missing = dir.join("missing.key");
        crate::delete_private_key_file(&missing).unwrap();

        let key_path = dir.join("real.key");
        write_private_key_bytes_no_clobber(&key_path, b"secret", KeyFileScope::User).unwrap();
        #[cfg(unix)]
        {
            let sym_leaf = dir.join("leaf-link.key");
            std::os::unix::fs::symlink(&key_path, &sym_leaf).unwrap();
            let leaf_err = crate::delete_private_key_file(&sym_leaf).unwrap_err();
            assert_eq!(leaf_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);
            assert!(key_path.exists());

            let sym_dir = dir.join("dir-link");
            std::os::unix::fs::symlink(&subdir, &sym_dir).unwrap();
            let real_in_sub = subdir.join("secret.key");
            write_private_key_bytes_no_clobber(&real_in_sub, b"secret", KeyFileScope::User)
                .unwrap();
            let anc_err = crate::delete_private_key_file(&sym_dir.join("secret.key")).unwrap_err();
            assert_eq!(anc_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);
            assert!(real_in_sub.exists());
        }
        crate::delete_private_key_file(&key_path).unwrap();
        assert!(!key_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
