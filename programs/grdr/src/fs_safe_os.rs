// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Platform-specific symlink/reparse and file-descriptor permission helpers for `fs_safe`.

use std::fs::{self, OpenOptions};
use std::path::Path;

use super::{FsSafeError, io_err};

#[cfg(any(target_os = "macos", test))]
pub(super) fn is_expected_macos_root_alias_target(path: &Path, target: &Path) -> bool {
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/var"), Some("private/var" | "/private/var"))
            | (Some("/tmp"), Some("private/tmp" | "/private/tmp"))
            | (Some("/etc"), Some("private/etc" | "/private/etc"))
    )
}

pub(super) fn is_os_root_alias(path: &Path, meta: &fs::Metadata) -> bool {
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

pub(super) fn apply_private_rw_flags(opts: &mut OpenOptions) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        opts.access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
    }
    #[cfg(not(windows))]
    {
        let _ = opts;
    }
}

pub(super) fn apply_private_write_flags(opts: &mut OpenOptions) {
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

pub(super) fn apply_private_append_flags(opts: &mut OpenOptions) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const FILE_APPEND_DATA: u32 = 0x0004;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        opts.access_mode(
            FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE | READ_CONTROL | WRITE_DAC,
        );
    }
    #[cfg(not(windows))]
    {
        let _ = opts;
    }
}

pub(super) fn apply_nofollow_flags(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    {
        0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o400_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "netbsd"
    )))]
    {
        compile_error!("Unsupported Unix target_os for O_NOFOLLOW");
    }
}

pub(super) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || is_reparse_point(meta)
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

pub(super) fn verify_same_file_identity(
    path: &Path,
    pre_meta: &fs::Metadata,
    handle_meta: &fs::Metadata,
) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != handle_meta.dev() || pre_meta.ino() != handle_meta.ino() {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if pre_meta.len() != handle_meta.len()
            || pre_meta.creation_time() != handle_meta.creation_time()
            || pre_meta.last_write_time() != handle_meta.last_write_time()
            || pre_meta.file_attributes() != handle_meta.file_attributes()
        {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if pre_meta.len() != handle_meta.len() {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
    }
    Ok(())
}

pub(super) fn is_nofollow_open_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        let code = err.raw_os_error();
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "mips", target_arch = "mips64")
        ))]
        {
            code == Some(90)
        }
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "sparc", target_arch = "sparc64")
        ))]
        {
            code == Some(62)
        }
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        {
            code == Some(40)
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            code == Some(62)
        }
        #[cfg(target_os = "freebsd")]
        {
            matches!(code, Some(62 | 31))
        }
        #[cfg(target_os = "netbsd")]
        {
            matches!(code, Some(62 | 79))
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "netbsd"
        )))]
        {
            compile_error!("Unsupported Unix target_os for ELOOP");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

pub(super) fn clear_readonly_for_wipe(
    path: &Path,
    pre_meta: &fs::Metadata,
) -> Result<fs::Metadata, FsSafeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = pre_meta.permissions().mode();
        if (mode & 0o200) != 0 {
            return Ok(pre_meta.clone());
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        apply_nofollow_flags(&mut opts);
        let file = open_verified_nofollow(path, pre_meta, &opts)?;
        let new_mode = (file
            .metadata()
            .map_err(|e| io_err(path, &e.to_string()))?
            .permissions()
            .mode()
            & 0o777)
            | 0o200;
        file.set_permissions(fs::Permissions::from_mode(new_mode))
            .map_err(|e| io_err(path, &e.to_string()))?;
        file.metadata().map_err(|e| io_err(path, &e.to_string()))
    }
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
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(pre_meta.clone())
    }
}

#[cfg(any(unix, windows))]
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

pub(super) fn create_safe_dir(dir: &Path, private_mode: bool) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        if private_mode {
            builder.mode(0o700);
        }
        builder.create(dir).map_err(|e| io_err(dir, &e.to_string()))
    }
    #[cfg(windows)]
    {
        fs::create_dir(dir).map_err(|e| io_err(dir, &e.to_string()))?;
        if private_mode {
            grdr_peer_os::fs_open::create_private_dir_all(dir)
                .map(|_| ())
                .map_err(|e| io_err(dir, &e.to_string()))?;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = private_mode;
        fs::create_dir(dir).map_err(|e| io_err(dir, &e.to_string()))
    }
}

pub(super) fn set_private_file_handle_mode(
    path: &Path,
    file: &fs::File,
) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| io_err(path, &e.to_string()))?;
    }
    #[cfg(windows)]
    {
        grdr_peer_os::fs_open::set_private_file_mode(file)
            .map_err(|e| io_err(path, &e.to_string()))?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, file);
    }
    Ok(())
}

pub(super) fn check_private_file_mode(path: &Path, meta: &fs::Metadata) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(FsSafeError::PolicyViolation {
                path: path.display().to_string(),
                detail: "private key file permissions must restrict group/other access (0600)"
                    .into(),
            });
        }
    }
    #[cfg(windows)]
    {
        let _ = meta;
        let file = grdr_peer_os::fs_open::open_nofollow_file(
            path,
            grdr_peer_os::fs_open::OpenNofollowAccess::ReadOnly,
            0o600,
        )
        .map_err(|e| io_err(path, &e.to_string()))?;
        grdr_peer_os::fs_open::verify_open_private_file(&file).map_err(|e| {
            FsSafeError::PolicyViolation {
                path: path.display().to_string(),
                detail: e.to_string(),
            }
        })?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
    }
    Ok(())
}
