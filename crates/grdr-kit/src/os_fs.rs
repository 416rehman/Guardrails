// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strictly read-only, descriptor-verified local filesystem adapter implementing [`grdr_ports::LocalFsPort`].

#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use grdr_ports::{LocalFsPort, RegularEntryKind};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Default read-only filesystem adapter used when callers do not inject one.
pub(crate) struct ReadOnlyOsFs;

impl LocalFsPort for ReadOnlyOsFs {
    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String> {
        check_no_ancestor_symlinks_impl(path)
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        check_no_ancestor_symlinks_impl(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    Ok(RegularEntryKind::UnsafeOrOther)
                } else if meta.file_type().is_file() {
                    Ok(RegularEntryKind::File)
                } else if meta.file_type().is_dir() {
                    Ok(RegularEntryKind::Dir)
                } else {
                    Ok(RegularEntryKind::UnsafeOrOther)
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(RegularEntryKind::Missing),
            Err(err) => Err(format!("failed inspecting {}: {err}", path.display())),
        }
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        let file = open_nofollow_regular_file(path, max_bytes)?;
        let cap = max_bytes.saturating_add(1);
        let mut bytes = Vec::new();
        file.take(cap)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err("file exceeds bounded read cap".to_owned());
        }
        Ok(bytes)
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        let bytes = self.read_bounded_regular_bytes(path, max_bytes)?;
        String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        #[cfg(unix)]
        {
            read_dir_entries_unix(dir)
        }
        #[cfg(not(unix))]
        {
            let pre_meta = verify_dir_nofollow(dir)?;
            let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let mut out = Vec::new();
            for entry in rd {
                out.push(entry.map_err(|e| format!("{}: {e}", dir.display()))?.path());
            }
            out.sort();
            verify_dir_post_read(dir, &pre_meta)?;
            Ok(out)
        }
    }

    fn ensure_dir_nofollow(&self, _dir: &Path, _private_dir: bool) -> Result<(), String> {
        Err("grdr-kit discovery is strictly read-only".to_owned())
    }

    fn atomic_write_nofollow(
        &self,
        _path: &Path,
        _bytes: &[u8],
        _private_file: bool,
    ) -> Result<(), String> {
        Err("grdr-kit discovery is strictly read-only".to_owned())
    }

    fn remove_regular_file_nofollow(&self, _path: &Path) -> Result<(), String> {
        Err("grdr-kit discovery is strictly read-only".to_owned())
    }
}

fn reject_path_traversal(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("empty filesystem path".to_owned());
    }
    let text = path.to_string_lossy();
    if text.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("path contains NUL or control character".to_owned());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!("path traversal disallowed at {}", path.display()));
    }
    Ok(())
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn is_os_root_alias(path: &Path, meta: &fs::Metadata) -> bool {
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
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, meta);
        false
    }
}

fn check_no_ancestor_symlinks_impl(path: &Path) -> Result<(), String> {
    reject_path_traversal(path)?;
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut acc = PathBuf::new();
    for comp in parent.components() {
        acc.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if is_os_root_alias(&acc, &meta) {
                        continue;
                    }
                    return Err(format!("refusing symlink ancestor at {}", acc.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("non-directory ancestor at {}", acc.display()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(format!("failed inspecting {}: {err}", acc.display())),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_nofollow_unix(path: &Path, is_dir: bool) -> Result<File, String> {
    use rustix::fs::{Mode, OFlags, open};
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if is_dir {
        flags |= OFlags::DIRECTORY;
    }
    let fd = open(path, flags, Mode::empty())
        .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    Ok(File::from(fd))
}

#[cfg(unix)]
fn read_dir_entries_unix(dir: &Path) -> Result<Vec<PathBuf>, String> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    check_no_ancestor_symlinks_impl(dir)?;
    let pre_meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed inspecting {}: {e}", dir.display()))?;
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.file_type().is_dir() {
        return Err("not a regular directory".to_owned());
    }
    let file = open_nofollow_unix(dir, true)?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("failed stating opened {}: {e}", dir.display()))?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.file_type().is_dir() {
        return Err("opened descriptor is not a regular directory".to_owned());
    }
    verify_same_entry_identity(dir, &pre_meta, &fd_meta)?;
    let mut reader = rustix::fs::Dir::new(file)
        .map_err(|e| format!("failed reading directory {}: {e}", dir.display()))?;
    let mut out = Vec::new();
    while let Some(entry) = reader.next() {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        out.push(dir.join(OsStr::from_bytes(name)));
    }
    out.sort();
    Ok(out)
}

#[cfg(windows)]
fn apply_nofollow_file_flags(opts: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt as _;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(windows)]
fn apply_nofollow_dir_flags(opts: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt as _;
    opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
}

fn verify_same_entry_identity(
    path: &Path,
    pre_meta: &fs::Metadata,
    other_meta: &fs::Metadata,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre_meta.dev() != other_meta.dev() || pre_meta.ino() != other_meta.ino() {
            return Err(format!("entry swapped during open at {}", path.display()));
        }
    }
    #[cfg(windows)]
    {
        // Volume serial + file index need unsafe Win32 FFI; grdr-kit forbids unsafe code.
        use std::os::windows::fs::MetadataExt as _;
        if pre_meta.creation_time() != other_meta.creation_time()
            || pre_meta.file_size() != other_meta.file_size()
            || pre_meta.file_attributes() != other_meta.file_attributes()
        {
            return Err(format!("entry swapped during open at {}", path.display()));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if pre_meta.len() != other_meta.len() {
            return Err(format!("entry swapped during open at {}", path.display()));
        }
    }
    Ok(())
}

fn open_nofollow_regular_file(path: &Path, max_bytes: u64) -> Result<File, String> {
    check_no_ancestor_symlinks_impl(path)?;
    let pre_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed inspecting {}: {e}", path.display()))?;
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.file_type().is_file() {
        return Err("not a regular file".to_owned());
    }
    if pre_meta.len() > max_bytes {
        return Err("file exceeds bounded read cap".to_owned());
    }

    #[cfg(unix)]
    let file = open_nofollow_unix(path, false)?;
    #[cfg(not(unix))]
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        apply_nofollow_file_flags(&mut opts);
        opts.open(path)
            .map_err(|e| format!("failed opening {}: {e}", path.display()))?
    };
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("failed stating opened {}: {e}", path.display()))?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.file_type().is_file() {
        return Err("opened descriptor is not a regular file".to_owned());
    }
    verify_same_entry_identity(path, &pre_meta, &fd_meta)?;
    if fd_meta.len() > max_bytes {
        return Err("file exceeds bounded read cap".to_owned());
    }
    Ok(file)
}

#[cfg(not(unix))]
fn verify_dir_nofollow(dir: &Path) -> Result<fs::Metadata, String> {
    check_no_ancestor_symlinks_impl(dir)?;
    let pre_meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed inspecting {}: {e}", dir.display()))?;
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.file_type().is_dir() {
        return Err("not a regular directory".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    apply_nofollow_dir_flags(&mut opts);
    let handle = opts
        .open(dir)
        .map_err(|e| format!("failed opening directory {}: {e}", dir.display()))?;
    let fd_meta = handle
        .metadata()
        .map_err(|e| format!("failed stating opened {}: {e}", dir.display()))?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.file_type().is_dir() {
        return Err("opened descriptor is not a regular directory".to_owned());
    }
    verify_same_entry_identity(dir, &pre_meta, &fd_meta)?;
    Ok(pre_meta)
}

#[cfg(not(unix))]
fn verify_dir_post_read(dir: &Path, pre_meta: &fs::Metadata) -> Result<(), String> {
    check_no_ancestor_symlinks_impl(dir)?;
    let post_meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed inspecting {}: {e}", dir.display()))?;
    if is_symlink_or_reparse(&post_meta) || !post_meta.file_type().is_dir() {
        return Err("directory changed into symlink or non-directory".to_owned());
    }
    verify_same_entry_identity(dir, pre_meta, &post_meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct TempOsDir {
        root: PathBuf,
    }

    impl TempOsDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir()
                .join(format!("grdr-kit-osfs-{label}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).expect("create temp osfs dir");
            Self { root }
        }
    }

    impl Drop for TempOsDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn rejects_traversal_control_chars_and_oversized_reads() {
        let tmp = TempOsDir::new("bounds");
        let fs_port = ReadOnlyOsFs;

        assert!(fs_port.inspect_nofollow(Path::new("")).is_err());
        assert!(fs_port.inspect_nofollow(Path::new("bad\0path")).is_err());
        assert!(
            fs_port
                .inspect_nofollow(&tmp.root.join("../escape"))
                .is_err()
        );
        assert!(fs_port.inspect_nofollow(Path::new("./local")).is_err());
        assert!(
            fs_port
                .read_bounded_regular_bytes(&tmp.root.join("../escape"), 64)
                .is_err()
        );

        let small = tmp.root.join("small.json");
        fs::write(&small, b"{\"ok\":true}").expect("write small file");
        assert_eq!(
            fs_port
                .inspect_nofollow(&small)
                .expect("inspect regular file"),
            RegularEntryKind::File
        );
        assert_eq!(
            fs_port
                .read_bounded_regular_string(&small, 64)
                .expect("read small file"),
            "{\"ok\":true}"
        );

        let big = tmp.root.join("big.json");
        fs::write(&big, vec![b'a'; 128]).expect("write big file");
        let err = fs_port
            .read_bounded_regular_bytes(&big, 64)
            .expect_err("oversized file must be rejected");
        assert!(err.contains("bounded read cap"));

        let sub = tmp.root.join("sub");
        fs::create_dir_all(&sub).expect("create subdir");
        fs::write(sub.join("b.txt"), b"b").expect("write b");
        fs::write(sub.join("a.txt"), b"a").expect("write a");
        let entries = fs_port.read_dir_entries(&sub).expect("read_dir_entries");
        assert_eq!(entries, vec![sub.join("a.txt"), sub.join("b.txt")]);

        assert!(fs_port.ensure_dir_nofollow(&sub, false).is_err());
        assert!(fs_port.atomic_write_nofollow(&small, b"x", false).is_err());
        assert!(fs_port.remove_regular_file_nofollow(&small).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_rejects_symlink_files_dirs_and_ancestors() {
        use std::os::unix::fs::symlink;

        let tmp = TempOsDir::new("unix-sym");
        let fs_port = ReadOnlyOsFs;
        let real_dir = tmp.root.join("real");
        let real_file = real_dir.join("cfg.json");
        fs::create_dir_all(&real_dir).expect("create real dir");
        fs::write(&real_file, b"{}").expect("write real file");

        let link_file = tmp.root.join("link.json");
        symlink(&real_file, &link_file).expect("create file symlink");
        assert_eq!(
            fs_port.inspect_nofollow(&link_file).expect("inspect link"),
            RegularEntryKind::UnsafeOrOther
        );
        assert!(
            fs_port
                .read_bounded_regular_bytes(&link_file, 1024)
                .is_err()
        );

        let link_dir = tmp.root.join("link-dir");
        symlink(&real_dir, &link_dir).expect("create dir symlink");
        assert_eq!(
            fs_port
                .inspect_nofollow(&link_dir)
                .expect("inspect dir link"),
            RegularEntryKind::UnsafeOrOther
        );
        assert!(fs_port.read_dir_entries(&link_dir).is_err());
        assert!(
            fs_port
                .check_no_ancestor_symlinks(&link_dir.join("cfg.json"))
                .is_err()
        );
        assert!(
            fs_port
                .read_bounded_regular_bytes(&link_dir.join("cfg.json"), 1024)
                .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_junction_reparse_points_and_ancestors() {
        use std::process::Command;

        let tmp = TempOsDir::new("win-junction");
        let fs_port = ReadOnlyOsFs;
        let target_dir = tmp.root.join("target");
        let target_file = target_dir.join("settings.json");
        fs::create_dir_all(&target_dir).expect("create target dir");
        fs::write(&target_file, b"{}").expect("write target file");

        let junction = tmp.root.join("junction");
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target_dir)
            .output()
            .expect("spawn mklink /J");
        assert!(output.status.success(), "mklink /J failed");

        assert_eq!(
            fs_port
                .inspect_nofollow(&junction)
                .expect("inspect junction"),
            RegularEntryKind::UnsafeOrOther
        );
        assert!(fs_port.read_dir_entries(&junction).is_err());
        assert!(
            fs_port
                .check_no_ancestor_symlinks(&junction.join("settings.json"))
                .is_err()
        );
        assert!(
            fs_port
                .inspect_nofollow(&junction.join("settings.json"))
                .is_err()
        );
        assert!(
            fs_port
                .read_bounded_regular_bytes(&junction.join("settings.json"), 1024)
                .is_err()
        );
    }
}
