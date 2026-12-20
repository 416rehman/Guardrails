// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Descriptor-pinned Unix temporary-file staging and rename helpers.

use std::ffi::CString;
use std::fs::{File, Permissions};
use std::io::ErrorKind;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::unix_at_sys::{
    DirOpenMode, fstat_fd, fstatat_nofollow, is_regular_non_symlink, openat_file_create,
    renameat_entry, unlinkat_entry,
};
use crate::unix_dir_walk::{
    AncestorPolicy, DirPrivacy, WalkFailure, ensure_dir_pinned, path_segments,
    reject_path_traversal, split_parent_leaf, to_c_string, walk_dir_pinned,
};
use crate::unix_local_fs::{
    FilePrivacy, UnixFsError, WriteParentPolicy, ensure_leaf_target_safe, io_fs_err, map_walk_err,
};

const PERM_BITS_MASK: u32 = 0o777;
const PRIVATE_FILE_MODE: u32 = 0o600;
const DEFAULT_FILE_MODE: u32 = 0o644;
const EXECUTABLE_FILE_MODE: u32 = 0o755;
const MAX_TEMP_NAME_ATTEMPTS: usize = 8;

/// A temporary file created beside its destination inside a pinned directory descriptor.
/// It releases its parent descriptor immediately after creation so staging many entries keeps
/// open file descriptors `O(1)`. Uncommitted instances re-walk the parent without following
/// symlinks and unlink their temporary entry on drop.
pub struct UnixStagedFile {
    parent_dir: PathBuf,
    tmp_name: CString,
    tmp_dev: libc::dev_t,
    tmp_ino: libc::ino_t,
    dest_name: CString,
    dest_label: PathBuf,
    armed: bool,
}

impl Drop for UnixStagedFile {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Ok(parent_fd) = walk_dir_pinned(
            &self.parent_dir,
            DirOpenMode::Traverse,
            AncestorPolicy::ParentOfChild,
        ) && fstatat_nofollow(parent_fd.as_fd(), &self.tmp_name)
            .is_ok_and(|st| self.matches_staged_identity(&st))
        {
            let _ = unlinkat_entry(parent_fd.as_fd(), &self.tmp_name, 0);
        }
    }
}

impl UnixStagedFile {
    fn matches_staged_identity(&self, st: &libc::stat) -> bool {
        is_regular_non_symlink(st) && st.st_dev == self.tmp_dev && st.st_ino == self.tmp_ino
    }

    pub fn stage_create(
        dest: &Path,
        privacy: FilePrivacy,
        parent_policy: WriteParentPolicy,
    ) -> Result<(File, Self), UnixFsError> {
        reject_non_dir_target(dest)?;
        let (parent, leaf_cstr, _) =
            split_parent_leaf(dest).map_err(UnixFsError::SymlinkOrUnsafe)?;
        let parent_privacy = match (parent_policy, privacy) {
            (WriteParentPolicy::Harden, FilePrivacy::Private) => DirPrivacy::Private,
            _ => DirPrivacy::Shared,
        };
        let parent_fd = ensure_dir_pinned(
            parent,
            parent_privacy,
            DirOpenMode::Read,
            AncestorPolicy::ParentOfChild,
        )
        .map_err(|err| map_walk_err(parent, err))?;
        ensure_leaf_target_safe(parent_fd.as_fd(), &leaf_cstr, dest)?;
        let tmp = create_random_temp_at(&parent_fd, parent, privacy)?;
        drop(parent_fd);
        Ok((
            tmp.file,
            Self {
                parent_dir: parent.to_path_buf(),
                tmp_name: tmp.tmp_cstr,
                tmp_dev: tmp.dev,
                tmp_ino: tmp.ino,
                dest_name: leaf_cstr,
                dest_label: dest.to_path_buf(),
                armed: true,
            },
        ))
    }

    pub fn commit(mut self) -> Result<(), UnixFsError> {
        let parent_fd = walk_dir_pinned(
            &self.parent_dir,
            DirOpenMode::Read,
            AncestorPolicy::ParentOfChild,
        )
        .map_err(|err| map_walk_err(&self.parent_dir, err))?;
        let tmp_stat = fstatat_nofollow(parent_fd.as_fd(), &self.tmp_name)
            .map_err(|e| io_fs_err(&self.dest_label, e))?;
        if !self.matches_staged_identity(&tmp_stat) {
            return Err(UnixFsError::SymlinkOrUnsafe(format!(
                "refusing symlink, non-regular, or replaced staged file for {}",
                self.dest_label.display()
            )));
        }
        ensure_leaf_target_safe(parent_fd.as_fd(), &self.dest_name, &self.dest_label)?;
        renameat_entry(
            parent_fd.as_fd(),
            &self.tmp_name,
            parent_fd.as_fd(),
            &self.dest_name,
        )
        .map_err(|e| io_fs_err(&self.dest_label, e))?;
        self.armed = false;
        File::from(parent_fd)
            .sync_all()
            .map_err(|e| io_fs_err(&self.parent_dir, e))
    }

    pub fn discard(mut self) -> Result<(), UnixFsError> {
        self.armed = false;
        let parent_fd = match walk_dir_pinned(
            &self.parent_dir,
            DirOpenMode::Traverse,
            AncestorPolicy::ParentOfChild,
        ) {
            Ok(fd) => fd,
            Err(WalkFailure::Missing) => return Ok(()),
            Err(err) => return Err(map_walk_err(&self.parent_dir, err)),
        };
        match fstatat_nofollow(parent_fd.as_fd(), &self.tmp_name) {
            Ok(st) if !self.matches_staged_identity(&st) => {
                return Err(UnixFsError::SymlinkOrUnsafe(format!(
                    "refusing to unlink non-regular or replaced staged file for {}",
                    self.dest_label.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(io_fs_err(&self.dest_label, err)),
        }
        match unlinkat_entry(parent_fd.as_fd(), &self.tmp_name, 0) {
            Err(err) if err.kind() != ErrorKind::NotFound => Err(io_fs_err(&self.dest_label, err)),
            _ => Ok(()),
        }
    }
}

/// A temporary file created inside a pinned staging directory, moved to a final path via
/// `renameat` when ready and unlinked on drop otherwise.
pub struct UnixTempFile {
    dir_fd: Option<OwnedFd>,
    tmp_name: CString,
    tmp_path: PathBuf,
    armed: bool,
}

impl Drop for UnixTempFile {
    fn drop(&mut self) {
        if self.armed
            && let Some(fd) = self.dir_fd.take()
        {
            let _ = unlinkat_entry(fd.as_fd(), &self.tmp_name, 0);
        }
    }
}

impl UnixTempFile {
    pub fn create(
        dir: &Path,
        dir_privacy: DirPrivacy,
        file_privacy: FilePrivacy,
    ) -> Result<(File, Self), UnixFsError> {
        reject_path_traversal(dir).map_err(UnixFsError::SymlinkOrUnsafe)?;
        let dir_fd = ensure_dir_pinned(
            dir,
            dir_privacy,
            DirOpenMode::Read,
            AncestorPolicy::StrictTarget,
        )
        .map_err(|err| map_walk_err(dir, err))?;
        let tmp = create_random_temp_at(&dir_fd, dir, file_privacy)?;
        Ok((
            tmp.file,
            Self {
                dir_fd: Some(dir_fd),
                tmp_name: tmp.tmp_cstr,
                tmp_path: dir.join(tmp.tmp_name),
                armed: true,
            },
        ))
    }

    pub fn path(&self) -> &Path {
        &self.tmp_path
    }

    pub fn rename_to(
        mut self,
        dest: &Path,
        dest_parent_privacy: DirPrivacy,
    ) -> Result<(), UnixFsError> {
        reject_non_dir_target(dest)?;
        let (dest_parent, dest_leaf, _) =
            split_parent_leaf(dest).map_err(UnixFsError::SymlinkOrUnsafe)?;
        let dest_parent_fd = ensure_dir_pinned(
            dest_parent,
            dest_parent_privacy,
            DirOpenMode::Read,
            AncestorPolicy::ParentOfChild,
        )
        .map_err(|err| map_walk_err(dest_parent, err))?;
        ensure_leaf_target_safe(dest_parent_fd.as_fd(), &dest_leaf, dest)?;
        let Some(src_dir_fd) = self.dir_fd.take() else {
            return Err(UnixFsError::Io {
                path: self.tmp_path.display().to_string(),
                kind: ErrorKind::InvalidInput,
                detail: "temporary file handle already consumed".to_owned(),
            });
        };
        if let Err(err) = renameat_entry(
            src_dir_fd.as_fd(),
            &self.tmp_name,
            dest_parent_fd.as_fd(),
            &dest_leaf,
        ) {
            self.dir_fd = Some(src_dir_fd);
            return Err(io_fs_err(dest, err));
        }
        self.armed = false;
        File::from(dest_parent_fd)
            .sync_all()
            .map_err(|e| io_fs_err(dest_parent, e))?;
        let src_parent = self
            .tmp_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::from(src_dir_fd)
            .sync_all()
            .map_err(|e| io_fs_err(src_parent, e))
    }

    pub fn discard(mut self) -> Result<(), UnixFsError> {
        self.armed = false;
        let Some(dir_fd) = self.dir_fd.take() else {
            return Ok(());
        };
        match unlinkat_entry(dir_fd.as_fd(), &self.tmp_name, 0) {
            Err(err) if err.kind() != ErrorKind::NotFound => Err(io_fs_err(&self.tmp_path, err)),
            _ => Ok(()),
        }
    }
}

/// Atomically moves a verified regular file to `to`, pinning both parent directory descriptors
/// and rejecting symlinks or non-regular files on either side.
pub fn rename_regular_nofollow_checked(
    from: &Path,
    to: &Path,
    to_parent_privacy: DirPrivacy,
) -> Result<(), UnixFsError> {
    reject_non_dir_target(from)?;
    reject_non_dir_target(to)?;
    let (from_parent, from_leaf, _) =
        split_parent_leaf(from).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let (to_parent, to_leaf, _) = split_parent_leaf(to).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let from_parent_fd = walk_dir_pinned(
        from_parent,
        DirOpenMode::Read,
        AncestorPolicy::ParentOfChild,
    )
    .map_err(|err| map_walk_err(from_parent, err))?;
    let from_stat =
        fstatat_nofollow(from_parent_fd.as_fd(), &from_leaf).map_err(|e| io_fs_err(from, e))?;
    if !is_regular_non_symlink(&from_stat) {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing symlink or non-regular source at {}",
            from.display()
        )));
    }
    let to_parent_fd = ensure_dir_pinned(
        to_parent,
        to_parent_privacy,
        DirOpenMode::Read,
        AncestorPolicy::ParentOfChild,
    )
    .map_err(|err| map_walk_err(to_parent, err))?;
    ensure_leaf_target_safe(to_parent_fd.as_fd(), &to_leaf, to)?;
    renameat_entry(
        from_parent_fd.as_fd(),
        &from_leaf,
        to_parent_fd.as_fd(),
        &to_leaf,
    )
    .map_err(|e| io_fs_err(to, e))?;
    File::from(to_parent_fd)
        .sync_all()
        .map_err(|e| io_fs_err(to_parent, e))?;
    File::from(from_parent_fd)
        .sync_all()
        .map_err(|e| io_fs_err(from_parent, e))
}

fn reject_non_dir_target(path: &Path) -> Result<(), UnixFsError> {
    reject_path_traversal(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    if path_segments(path)
        .map_err(UnixFsError::SymlinkOrUnsafe)?
        .is_empty()
    {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing directory target at {}",
            path.display()
        )));
    }
    Ok(())
}

fn mode_for(privacy: FilePrivacy) -> u32 {
    match privacy {
        FilePrivacy::Private => PRIVATE_FILE_MODE,
        FilePrivacy::Shared => DEFAULT_FILE_MODE,
        FilePrivacy::Executable => EXECUTABLE_FILE_MODE,
    }
}

struct CreatedTemp {
    file: File,
    tmp_cstr: CString,
    tmp_name: String,
    dev: libc::dev_t,
    ino: libc::ino_t,
}

fn create_random_temp_at(
    dir_fd: &OwnedFd,
    dir: &Path,
    privacy: FilePrivacy,
) -> Result<CreatedTemp, UnixFsError> {
    let mode = mode_for(privacy);
    for _ in 0..MAX_TEMP_NAME_ATTEMPTS {
        let mut rnd = [0_u8; 8];
        grdr_crypto::fill_random(&mut rnd).map_err(|e| UnixFsError::Io {
            path: dir.display().to_string(),
            kind: ErrorKind::Other,
            detail: e.to_string(),
        })?;
        let mut hex = String::with_capacity(16);
        for byte in rnd {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        let tmp_name = format!(".grdr-{hex}.tmp");
        let tmp_cstr =
            to_c_string(tmp_name.as_bytes(), dir).map_err(UnixFsError::SymlinkOrUnsafe)?;
        match openat_file_create(
            dir_fd.as_fd(),
            &tmp_cstr,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        ) {
            Ok(file) => {
                let meta = match fstat_fd(file.as_fd()) {
                    Ok(meta) => meta,
                    Err(err) => {
                        let _ = unlinkat_entry(dir_fd.as_fd(), &tmp_cstr, 0);
                        return Err(io_fs_err(dir, err));
                    }
                };
                #[allow(
                    clippy::useless_conversion,
                    reason = "st_mode is u16 on Darwin/BSD and u32 on Linux"
                )]
                let current_mode = u32::from(meta.st_mode) & PERM_BITS_MASK;
                if current_mode != mode
                    && let Err(err) = file.set_permissions(Permissions::from_mode(mode))
                {
                    let _ = unlinkat_entry(dir_fd.as_fd(), &tmp_cstr, 0);
                    return Err(io_fs_err(dir, err));
                }
                return Ok(CreatedTemp {
                    file,
                    tmp_cstr,
                    tmp_name,
                    dev: meta.st_dev,
                    ino: meta.st_ino,
                });
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(io_fs_err(dir, err)),
        }
    }
    Err(UnixFsError::Io {
        path: dir.display().to_string(),
        kind: ErrorKind::AlreadyExists,
        detail: "exhausted random temporary filename attempts".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;

    use super::{FilePrivacy, UnixFsError, UnixStagedFile, WriteParentPolicy};

    fn make_temp_dir(label: &str) -> PathBuf {
        let mut rnd = [0_u8; 8];
        grdr_crypto::fill_random(&mut rnd).expect("fill_random");
        let mut hex = String::with_capacity(16);
        for byte in rnd {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        let dir = std::env::temp_dir().join(format!("grdr-staged-{label}-{hex}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn swap_staged_with_regular_file(staged: &UnixStagedFile, replacement: &[u8]) -> PathBuf {
        let name = staged.tmp_name.to_str().expect("utf8 tmp name");
        let tmp_path = staged.parent_dir.join(name);
        let alt_path = staged.parent_dir.join("alt-regular");
        fs::write(&alt_path, replacement).expect("write replacement");
        fs::rename(&alt_path, &tmp_path).expect("swap temp file");
        tmp_path
    }

    #[test]
    fn commit_discard_and_drop_refuse_swapped_regular_temp_file() {
        let dir = make_temp_dir("swap");
        let dest = dir.join("dest.bin");

        let (mut f1, s1) =
            UnixStagedFile::stage_create(&dest, FilePrivacy::Private, WriteParentPolicy::Harden)
                .expect("stage commit");
        f1.write_all(b"original").expect("write");
        drop(f1);
        let p1 = swap_staged_with_regular_file(&s1, b"swapped-commit");
        assert!(matches!(s1.commit(), Err(UnixFsError::SymlinkOrUnsafe(_))));
        assert!(!dest.exists());
        assert_eq!(fs::read(&p1).expect("read p1"), b"swapped-commit");

        let (mut f2, s2) =
            UnixStagedFile::stage_create(&dest, FilePrivacy::Private, WriteParentPolicy::Harden)
                .expect("stage discard");
        f2.write_all(b"original").expect("write");
        drop(f2);
        let p2 = swap_staged_with_regular_file(&s2, b"swapped-discard");
        assert!(matches!(s2.discard(), Err(UnixFsError::SymlinkOrUnsafe(_))));
        assert_eq!(fs::read(&p2).expect("read p2"), b"swapped-discard");

        let (mut f3, s3) =
            UnixStagedFile::stage_create(&dest, FilePrivacy::Private, WriteParentPolicy::Harden)
                .expect("stage drop");
        f3.write_all(b"original").expect("write");
        drop(f3);
        let p3 = swap_staged_with_regular_file(&s3, b"swapped-drop");
        drop(s3);
        assert_eq!(fs::read(&p3).expect("read p3"), b"swapped-drop");

        let _ = fs::remove_dir_all(&dir);
    }
}
