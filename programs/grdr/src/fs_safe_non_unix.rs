// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Non-Unix symlink/reparse-safe filesystem helpers for `fs_safe`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use grdr_crypto::fill_random;

use super::os::{
    apply_nofollow_flags, is_symlink_or_reparse, set_private_file_handle_mode,
    verify_same_file_identity,
};
use super::{
    FsSafeError, io_err, is_valid_os_root_alias_ancestor, read_file_bounded,
    reject_symlinks_on_existing_prefixes,
};

fn apply_private_write_flags(opts: &mut OpenOptions) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        opts.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
    }
    #[cfg(not(windows))]
    {
        let _ = opts;
    }
}

pub(super) fn is_nofollow_open_error(err: &std::io::Error) -> bool {
    let _ = err;
    false
}

pub(super) fn clear_readonly_for_wipe(
    path: &Path,
    pre_meta: &fs::Metadata,
) -> Result<fs::Metadata, FsSafeError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        if !pre_meta.permissions().readonly() {
            return Ok(pre_meta.clone());
        }
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        let mut opts = OpenOptions::new();
        opts.access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES);
        apply_nofollow_flags(&mut opts);
        let file = open_verified_nofollow(path, pre_meta, &opts)?;
        let handle_meta = file.metadata().map_err(|e| io_err(path, &e.to_string()))?;
        let mut perms = handle_meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        file.set_permissions(perms)
            .map_err(|e| io_err(path, &e.to_string()))?;
        file.metadata().map_err(|e| io_err(path, &e.to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(pre_meta.clone())
    }
}

#[cfg(windows)]
fn open_verified_nofollow(
    path: &Path,
    pre_meta: &fs::Metadata,
    opts: &OpenOptions,
) -> Result<fs::File, FsSafeError> {
    let file = match opts.open(path) {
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
    verify_same_file_identity(path, pre_meta, &handle_meta)?;
    Ok(file)
}

fn create_safe_dir(dir: &Path, private_mode: bool) -> Result<(), FsSafeError> {
    let created = {
        #[cfg(windows)]
        {
            let res = fs::create_dir(dir);
            if res.is_ok() && private_mode {
                grdr_peer_os::fs_open::restrict_windows_private_dir(dir)
                    .map_err(|e| io_err(dir, &e.to_string()))?;
            }
            res
        }
        #[cfg(not(windows))]
        {
            let _ = private_mode;
            fs::create_dir(dir)
        }
    };
    match created {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir).map_err(|e| io_err(dir, &e.to_string()))?;
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(FsSafeError::SymlinkForbidden(dir.display().to_string()));
            }
            Ok(())
        }
        Err(err) => Err(io_err(dir, &err.to_string())),
    }
}

pub(super) fn ensure_safe_dir_all_not_unix(
    dir: &Path,
    private_mode: bool,
) -> Result<(), FsSafeError> {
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

pub(super) fn open_regular_not_unix(path: &Path) -> Result<fs::File, FsSafeError> {
    reject_symlinks_on_existing_prefixes(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e.to_string()))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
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
    Ok(file)
}

pub(super) fn read_bounded_regular_not_unix(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, FsSafeError> {
    let file = open_regular_not_unix(path)?;
    let len = file
        .metadata()
        .map_err(|e| io_err(path, &e.to_string()))?
        .len();
    if len > max_bytes {
        return Err(FsSafeError::PolicyViolation {
            path: path.display().to_string(),
            detail: format!("size {len} exceeds bound {max_bytes}"),
        });
    }
    read_file_bounded(path, file, max_bytes)
}

pub(super) fn atomic_write_bytes_not_unix(
    dest: &Path,
    bytes: &[u8],
    private_mode: bool,
) -> Result<(), FsSafeError> {
    reject_symlinks_on_existing_prefixes(dest)?;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_safe_dir_all_not_unix(parent, private_mode)?;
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

pub(super) fn unique_staging_path(dest: &Path) -> Result<PathBuf, FsSafeError> {
    let mut rnd = [0_u8; 8];
    fill_random(&mut rnd).map_err(|e| FsSafeError::Crypto {
        path: dest.display().to_string(),
        detail: e.to_string(),
    })?;
    let mut hex = String::with_capacity(16);
    for byte in rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(dir.join(format!(".grdr-{hex}.tmp")))
}
