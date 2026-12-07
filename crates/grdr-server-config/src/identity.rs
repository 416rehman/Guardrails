// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment identity directory and the deployment id kept in it. `grdr-server` adopts
//! the id at start and `grdr server keys` binds the online keys to it, so both resolve the
//! directory and read or create the id here.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use grdr_crypto::{KeyFileScope, create_private_dir};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::ProfileKind;
pub use grdr_schema::is_valid_deployment_id;

use crate::state_layout::{DEPLOYMENT_ID_FILE, resolve_cluster_dirs};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

struct StagedFileCleanup<'a>(&'a Path);

impl Drop for StagedFileCleanup<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

/// The directory that holds the deployment id, the online key set and the default `local`
/// root key: `server.data_dir` for `embedded`, the cluster state directory for `ha` and
/// `distributed` (as [`resolve_cluster_dirs`] places it for the server).
pub fn identity_dir(
    profile: ProfileKind,
    data_dir: Option<PathBuf>,
    object_store_dir: Option<PathBuf>,
    code: &'static str,
) -> Result<PathBuf, CodedError> {
    match profile {
        ProfileKind::Embedded => match (data_dir, object_store_dir) {
            (Some(dir), None) => Ok(dir),
            (_, Some(_)) => Err(CodedError::new(
                code,
                "The embedded profile keeps its state in --data-dir only.",
                "Drop --object-store-dir, or pass --profile ha or --profile distributed.",
            )),
            (None, None) => Err(CodedError::new(
                code,
                "The embedded profile needs --data-dir.",
                "Pass the server data directory (server.data_dir).",
            )),
        },
        ProfileKind::Ha | ProfileKind::Distributed => {
            Ok(resolve_cluster_dirs(data_dir, object_store_dir, profile.as_str(), code)?.state_dir)
        }
    }
}

/// A new deployment id, for a deployment that has none yet.
pub fn new_deployment_id() -> Result<String, CodedError> {
    let bytes = grdr_crypto::random_bytes_16().map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("No entropy for a deployment id: {e}"),
            "Retry once the system random source is available.",
        )
    })?;
    Ok(format!("dep-{}", grdr_crypto::encode_lower_hex(&bytes)))
}

/// The deployment id stored in `dir`, if there is one.
pub fn read_deployment_id(dir: &Path, max_bytes: u64) -> Result<Option<String>, CodedError> {
    let path = dir.join(DEPLOYMENT_ID_FILE);
    let Some(file) = open_regular_id_file(&path)? else {
        return Ok(None);
    };
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|e| io_error(&path, &e.to_string()))?;
    let id = raw.trim();
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes || !is_valid_deployment_id(id) {
        return Err(io_error(&path, "the file holds an unusable deployment id"));
    }
    Ok(Some(id.to_owned()))
}

/// Adopts the deployment id stored in `dir`, or stores `candidate` when there is none, and
/// returns the id now in force. The id is staged and hard-linked into place, so a concurrent
/// reader sees no file or a complete one, and of two concurrent writers exactly one wins.
pub fn adopt_or_create_deployment_id(
    dir: &Path,
    candidate: &str,
    max_bytes: u64,
) -> Result<String, CodedError> {
    if !is_valid_deployment_id(candidate)
        || u64::try_from(candidate.len()).unwrap_or(u64::MAX) > max_bytes
    {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!("Deployment id `{candidate}` is not usable."),
            "Use printable ASCII without spaces, quotes or backslashes.",
        ));
    }
    if let Some(stored) = read_deployment_id(dir, max_bytes)? {
        return Ok(stored);
    }
    ensure_safe_dir_all(dir)?;
    let path = dir.join(DEPLOYMENT_ID_FILE);
    let nonce = grdr_crypto::random_bytes_16().map_err(|e| io_error(dir, &e.to_string()))?;
    let staged = dir.join(format!(
        "{DEPLOYMENT_ID_FILE}.{}",
        grdr_crypto::encode_lower_hex(&nonce)
    ));
    let _cleanup = StagedFileCleanup(&staged);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    apply_nofollow_flags(&mut opts, false);
    let mut file = opts
        .open(&staged)
        .map_err(|e| io_error(&staged, &e.to_string()))?;
    file.write_all(candidate.as_bytes())
        .map_err(|e| io_error(&staged, &e.to_string()))?;
    file.sync_all()
        .map_err(|e| io_error(&staged, &e.to_string()))?;
    drop(file);
    match fs::hard_link(&staged, &path) {
        Ok(()) => Ok(candidate.to_owned()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => read_deployment_id(dir, max_bytes)?
            .ok_or_else(|| io_error(&path, "the deployment id disappeared while adopting it")),
        Err(err) => Err(io_error(&path, &err.to_string())),
    }
}

fn open_regular_id_file(path: &Path) -> Result<Option<File>, CodedError> {
    reject_symlinks_on_existing_prefixes(path)?;
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_error(path, &err.to_string())),
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(io_error(
            path,
            "deployment id path must be a regular file, not a symlink, reparse point, or special file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow_flags(&mut opts, true);
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_error(path, &err.to_string())),
    };
    let post_meta = file
        .metadata()
        .map_err(|e| io_error(path, &e.to_string()))?;
    if is_symlink_or_reparse(&post_meta) || !post_meta.is_file() {
        return Err(io_error(
            path,
            "deployment id handle is not a regular non-reparse file",
        ));
    }
    verify_same_file_identity(path, &pre_meta, &post_meta)?;
    Ok(Some(file))
}

fn reject_symlinks_on_existing_prefixes(path: &Path) -> Result<(), CodedError> {
    walk_path_prefixes(path, false)
}

fn ensure_safe_dir_all(dir: &Path) -> Result<(), CodedError> {
    walk_path_prefixes(dir, true)
}

fn walk_path_prefixes(path: &Path, create_dirs: bool) -> Result<(), CodedError> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io_error(path, "unsafe path or parent traversal refused"));
    }
    let mut acc = PathBuf::new();
    let mut comps = path.components().peekable();
    while let Some(comp) = comps.next() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        let is_dir_component = create_dirs || comps.peek().is_some();
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if is_dir_component && is_os_root_alias(&acc, &meta) {
                        continue;
                    }
                    return Err(io_error(&acc, "symlink or reparse component refused"));
                }
                if is_dir_component && !meta.is_dir() {
                    return Err(io_error(&acc, "non-directory component refused"));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_dirs {
                    break;
                }
                create_private_dir(&acc, KeyFileScope::User)
                    .map_err(|e| io_error(&acc, &e.to_string()))?;
            }
            Err(err) => return Err(io_error(&acc, &err.to_string())),
        }
    }
    Ok(())
}

fn apply_nofollow_flags(opts: &mut OpenOptions, nonblock: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if nonblock {
            flags |= libc::O_NONBLOCK;
        }
        opts.custom_flags(flags);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let _ = nonblock;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (opts, nonblock);
    }
}

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    false
}

fn is_os_root_alias(path: &Path, meta: &Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt as _;
        meta.uid() == 0
            && fs::read_link(path).is_ok_and(|target| {
                matches!(
                    (path.to_str(), target.to_str()),
                    (Some("/var"), Some("private/var" | "/private/var"))
                        | (Some("/tmp"), Some("private/tmp" | "/private/tmp"))
                        | (Some("/etc"), Some("private/etc" | "/private/etc"))
                )
            })
            && fs::metadata(path).is_ok_and(|target| target.is_dir())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, meta);
        false
    }
}

fn verify_same_file_identity(
    path: &Path,
    pre: &Metadata,
    post: &Metadata,
) -> Result<(), CodedError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(io_error(path, "deployment id file changed during open"));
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
            return Err(io_error(path, "deployment id file changed during open"));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if pre.len() != post.len() {
            return Err(io_error(path, "deployment id file changed during open"));
        }
    }
    Ok(())
}

fn io_error(path: &Path, detail: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Deployment id `{}`: {detail}", path.display()),
        "Check the state directory's permissions, or restore the deployment.id devices pin.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "GRDR-TEST-0001";
    const MAX: u64 = 256;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!(
            "grdr-identity-{}",
            grdr_crypto::encode_lower_hex(&grdr_crypto::random_bytes_16().unwrap())
        ))
    }

    #[test]
    fn identity_dir_is_the_state_dir_the_server_resolves() {
        let base = temp();
        let data = Some(base.join("data"));
        let objects = Some(base.join("objects"));
        assert_eq!(
            identity_dir(ProfileKind::Embedded, data.clone(), None, CODE).unwrap(),
            base.join("data")
        );
        assert!(identity_dir(ProfileKind::Embedded, data.clone(), objects.clone(), CODE).is_err());
        assert!(identity_dir(ProfileKind::Embedded, None, None, CODE).is_err());
        for profile in [ProfileKind::Ha, ProfileKind::Distributed] {
            for (d, o) in [
                (data.clone(), None),
                (None, objects.clone()),
                (data.clone(), objects.clone()),
            ] {
                let server = resolve_cluster_dirs(d.clone(), o.clone(), "HA", CODE)
                    .unwrap()
                    .state_dir;
                assert_eq!(identity_dir(profile, d, o, CODE).unwrap(), server);
            }
        }
        assert_eq!(
            identity_dir(ProfileKind::Ha, data, None, CODE).unwrap(),
            base.join("data").join("state")
        );
    }

    #[test]
    fn the_first_id_wins_and_later_ones_adopt_it() {
        let dir = temp();
        assert_eq!(read_deployment_id(&dir, MAX).unwrap(), None);
        assert_eq!(
            adopt_or_create_deployment_id(&dir, "dep-a", MAX).unwrap(),
            "dep-a"
        );
        assert_eq!(
            adopt_or_create_deployment_id(&dir, "dep-b", MAX).unwrap(),
            "dep-a"
        );
        assert_eq!(
            read_deployment_id(&dir, MAX).unwrap().as_deref(),
            Some("dep-a")
        );
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "no staged file is left behind");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_creators_agree_on_one_id() {
        let dir = temp();
        let ids: Vec<String> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|n| {
                    let dir = dir.clone();
                    s.spawn(move || {
                        adopt_or_create_deployment_id(&dir, &format!("dep-{n}"), MAX).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(ids.windows(2).all(|w| w[0] == w[1]), "{ids:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unusable_ids_are_refused() {
        let dir = temp();
        for bad in ["", "dep \"x\"", r"dep\x", "déploiement", "dep x"] {
            assert!(
                adopt_or_create_deployment_id(&dir, bad, MAX).is_err(),
                "{bad}"
            );
        }
        assert!(!dir.join(DEPLOYMENT_ID_FILE).exists());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(DEPLOYMENT_ID_FILE), "dep \"x\"").unwrap();
        assert!(read_deployment_id(&dir, MAX).is_err());
        std::fs::write(dir.join(DEPLOYMENT_ID_FILE), "d".repeat(300)).unwrap();
        assert!(read_deployment_id(&dir, MAX).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn non_regular_leaf_and_traversal_are_refused() {
        let base = temp();
        std::fs::create_dir_all(&base).unwrap();
        let dir_as_leaf = base.join("dir-leaf");
        std::fs::create_dir_all(dir_as_leaf.join(DEPLOYMENT_ID_FILE)).unwrap();
        assert!(read_deployment_id(&dir_as_leaf, MAX).is_err());
        assert!(adopt_or_create_deployment_id(&dir_as_leaf, "dep-a", MAX).is_err());

        let escaped = base.join("sub").join("..").join("real");
        assert!(read_deployment_id(&escaped, MAX).is_err());
        assert!(adopt_or_create_deployment_id(&escaped, "dep-a", MAX).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn junction_directory_is_refused() {
        let base = temp();
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join(DEPLOYMENT_ID_FILE), "dep-real").unwrap();
        let junc = base.join("junc");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junc)
            .arg(&real)
            .status()
            .unwrap();
        if status.success() {
            assert!(read_deployment_id(&junc, MAX).is_err());
            assert!(adopt_or_create_deployment_id(&junc, "dep-new", MAX).is_err());
            let _ = std::fs::remove_dir(&junc);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_and_fifo_deployment_id_are_refused() {
        let base = temp();
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("outside.id");
        std::fs::write(&target, "dep-outside").unwrap();

        let sym_leaf_dir = base.join("sym-leaf");
        std::fs::create_dir_all(&sym_leaf_dir).unwrap();
        std::os::unix::fs::symlink(&target, sym_leaf_dir.join(DEPLOYMENT_ID_FILE)).unwrap();
        assert!(read_deployment_id(&sym_leaf_dir, MAX).is_err());
        assert!(adopt_or_create_deployment_id(&sym_leaf_dir, "dep-a", MAX).is_err());

        let real_sub = base.join("real-sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        let sym_dir = base.join("sym-dir");
        std::os::unix::fs::symlink(&real_sub, &sym_dir).unwrap();
        assert!(read_deployment_id(&sym_dir, MAX).is_err());
        assert!(adopt_or_create_deployment_id(&sym_dir, "dep-a", MAX).is_err());

        let fifo_dir = base.join("fifo-dir");
        std::fs::create_dir_all(&fifo_dir).unwrap();
        let fifo = fifo_dir.join(DEPLOYMENT_ID_FILE);
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(read_deployment_id(&fifo_dir, MAX).is_err());
            assert!(adopt_or_create_deployment_id(&fifo_dir, "dep-a", MAX).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn created_identity_dirs_have_owner_only_permissions() {
        let base = temp();
        let outer = base.join("cluster");
        let inner = outer.join("state");
        assert_eq!(
            adopt_or_create_deployment_id(&inner, "dep-private", MAX).unwrap(),
            "dep-private"
        );
        grdr_crypto::verify_private_dir_permissions(&outer, KeyFileScope::User).unwrap();
        grdr_crypto::verify_private_dir_permissions(&inner, KeyFileScope::User).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for dir in [&outer, &inner] {
                let mode = std::fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "expected 0700 on {}", dir.display());
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
