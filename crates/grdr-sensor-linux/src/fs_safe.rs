// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::SensorError;

pub(crate) fn open_nofollow_bounded_bytes(
    path: &Path,
    max_bytes: u64,
    context: &str,
) -> Result<Vec<u8>, SensorError> {
    if max_bytes == 0 {
        return Err(SensorError::CatalogueLoad {
            path: path.display().to_string(),
            detail: format!("{context}: max_bytes limit must be > 0"),
        });
    }
    let meta_link = fs::symlink_metadata(path).map_err(|err| SensorError::CatalogueLoad {
        path: path.display().to_string(),
        detail: err.to_string(),
    })?;
    if meta_link.file_type().is_symlink() || !meta_link.file_type().is_file() {
        return Err(SensorError::CatalogueLoad {
            path: path.display().to_string(),
            detail: format!("{context}: expected non-symlink regular file"),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file: File = opts.open(path).map_err(|err| SensorError::CatalogueLoad {
        path: path.display().to_string(),
        detail: err.to_string(),
    })?;
    let opened_meta = file.metadata().map_err(|err| SensorError::CatalogueLoad {
        path: path.display().to_string(),
        detail: err.to_string(),
    })?;
    if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
        return Err(SensorError::CatalogueLoad {
            path: path.display().to_string(),
            detail: format!("{context}: opened descriptor is not a regular file"),
        });
    }

    let cap_plus_one = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap_plus_one)
        .read_to_end(&mut buf)
        .map_err(|err| SensorError::CatalogueLoad {
            path: path.display().to_string(),
            detail: err.to_string(),
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(SensorError::CatalogueLoad {
            path: path.display().to_string(),
            detail: format!("{context}: file exceeds {max_bytes} byte limit"),
        });
    }
    Ok(buf)
}

pub(crate) fn read_nofollow_bounded_utf8(
    path: &Path,
    max_bytes: u64,
    context: &str,
) -> Result<String, SensorError> {
    let bytes = open_nofollow_bounded_bytes(path, max_bytes, context)?;
    String::from_utf8(bytes).map_err(|err| SensorError::CatalogueLoad {
        path: path.display().to_string(),
        detail: format!("{context}: invalid UTF-8: {err}"),
    })
}

pub(crate) fn verify_non_symlink_dir(
    dir: &Path,
    context: &str,
) -> Result<fs::ReadDir, SensorError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| SensorError::CatalogueLoad {
        path: dir.display().to_string(),
        detail: err.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SensorError::CatalogueLoad {
            path: dir.display().to_string(),
            detail: format!("{context}: expected non-symlink directory"),
        });
    }
    fs::read_dir(dir).map_err(|err| SensorError::CatalogueLoad {
        path: dir.display().to_string(),
        detail: err.to_string(),
    })
}

pub(crate) fn verify_ancestor_chain_non_symlink(
    path: &Path,
    check_leaf: bool,
    context: &str,
) -> Result<(), SensorError> {
    if path.as_os_str().is_empty() {
        return Err(SensorError::KernelProbe {
            path: String::new(),
            detail: format!("{context}: path cannot be empty"),
        });
    }
    let components: Vec<Component<'_>> = path.components().collect();
    let mut cur = PathBuf::new();
    for (idx, comp) in components.iter().enumerate() {
        if matches!(comp, Component::ParentDir) {
            return Err(SensorError::KernelProbe {
                path: path.display().to_string(),
                detail: format!("{context}: `..` traversal disallowed"),
            });
        }
        cur.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        let is_last = idx.saturating_add(1) == components.len();
        if is_last && !check_leaf {
            continue;
        }
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(SensorError::KernelProbe {
                    path: cur.display().to_string(),
                    detail: format!("{context}: stat ancestor failed: {err}"),
                });
            }
        };
        if meta.file_type().is_symlink() || (!is_last && !meta.is_dir()) {
            return Err(SensorError::KernelProbe {
                path: cur.display().to_string(),
                detail: format!("{context}: symlink or non-directory component rejected"),
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code, reason = "query effective uid via POSIX geteuid()")]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: geteuid takes no arguments and always succeeds returning current effective UID.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "query UNIX socket peer credentials via SO_PEERCRED"
)]
pub(crate) fn verify_unix_stream_peer_owner(
    stream: &impl std::os::unix::io::AsRawFd,
    context: &str,
) -> Result<i32, SensorError> {
    // SAFETY: libc::ucred is zero-initialized POD overwritten by getsockopt(SO_PEERCRED).
    let mut cred: libc::ucred = unsafe { core::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(core::mem::size_of::<libc::ucred>()).unwrap_or(0);
    // SAFETY: a valid fd borrowed from an owned socket and a stack ucred buffer of exact socklen_t.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 || usize::try_from(len).unwrap_or(0) != core::mem::size_of::<libc::ucred>() {
        return Err(SensorError::SeccheckParse {
            detail: format!(
                "{context}: SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    let euid = current_euid();
    if !peer_uid_allowed(cred.uid, euid) {
        return Err(SensorError::SeccheckParse {
            detail: format!(
                "{context}: peer uid={} denied (expected {euid} or 0)",
                cred.uid
            ),
        });
    }
    Ok(cred.pid)
}

#[cfg(target_os = "linux")]
pub(crate) fn kernel_failure(path: &str, detail: impl std::fmt::Display) -> SensorError {
    SensorError::KernelProbe {
        path: path.to_string(),
        detail: detail.to_string(),
    }
}

/// Preserves the full error source chain without requiring the optional `kernel-loader` feature.
#[cfg(target_os = "linux")]
pub(crate) fn kernel_error(path: &str, err: impl std::error::Error) -> SensorError {
    let mut detail = err.to_string();
    let mut cause = err.source();
    while let Some(inner) = cause {
        detail.push_str(": ");
        detail.push_str(&inner.to_string());
        cause = inner.source();
    }
    kernel_failure(path, detail)
}

/// A socket peer is trusted when it runs as root or as this process's own user.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn peer_uid_allowed(peer_uid: u32, euid: u32) -> bool {
    peer_uid == euid || peer_uid == 0
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn verify_unix_stream_peer_owner(
    _stream: &impl std::os::unix::io::AsRawFd,
    context: &str,
) -> Result<i32, SensorError> {
    Err(SensorError::KernelProbe {
        path: context.to_string(),
        detail: "SO_PEERCRED peer owner verification is only supported on Linux".into(),
    })
}

#[cfg(unix)]
pub(crate) fn verify_unix_owner_and_mode(
    meta: &fs::Metadata,
    euid: u32,
    forbidden_mode_bits: u32,
    path: &Path,
    context: &str,
) -> Result<(), SensorError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = meta.uid();
    if uid != euid && uid != 0 {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: format!("{context}: untrusted owner uid={uid} (expected {euid} or 0)"),
        });
    }
    let mode = meta.permissions().mode();
    if (mode & forbidden_mode_bits) != 0 {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: format!("{context}: permissive mode {:#o}", mode & 0o777),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::peer_uid_allowed;

    #[test]
    fn only_root_or_the_sensor_user_may_speak_on_its_sockets() {
        assert!(peer_uid_allowed(0, 1000));
        assert!(peer_uid_allowed(1000, 1000));
        assert!(peer_uid_allowed(0, 0));
        assert!(!peer_uid_allowed(1001, 1000));
        assert!(!peer_uid_allowed(65534, 0));
    }
}
