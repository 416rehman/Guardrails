// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::SensorError;
use crate::fs_safe::{verify_ancestor_chain_non_symlink, verify_non_symlink_dir};

pub const DEFAULT_BPFFS_PIN_ROOT: &str = "/sys/fs/bpf/grdr";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfPinState {
    Unloaded,
    Pinned,
    Replaced,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpffsLoaderConfig {
    pub pin_root: PathBuf,
    pub allow_existing_grdr_pin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHandleSummary {
    pub name: String,
    pub pin_path: PathBuf,
    pub state: BpfPinState,
}

impl Default for BpffsLoaderConfig {
    fn default() -> Self {
        Self {
            pin_root: PathBuf::from(DEFAULT_BPFFS_PIN_ROOT),
            allow_existing_grdr_pin: false,
        }
    }
}

pub fn ensure_bpffs_pin_dir(config: &BpffsLoaderConfig) -> Result<(), SensorError> {
    if config.pin_root.as_os_str().is_empty() || !config.pin_root.is_absolute() {
        return Err(SensorError::KernelProbe {
            path: config.pin_root.display().to_string(),
            detail: "bpffs pin_root must be a non-empty absolute path".into(),
        });
    }
    if config
        .pin_root
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(SensorError::KernelProbe {
            path: config.pin_root.display().to_string(),
            detail: "bpffs pin_root cannot contain `.` or `..` traversal".into(),
        });
    }
    verify_ancestor_chain_non_symlink(&config.pin_root, false, "bpffs pin_root")?;
    let parent = config.pin_root.parent().unwrap_or_else(|| Path::new("/"));
    verify_bpffs_filesystem(parent)?;
    create_private_pin_dir(&config.pin_root)?;
    let _ = verify_non_symlink_dir(&config.pin_root, "bpffs pin dir")?;
    verify_bpffs_filesystem(&config.pin_root)?;
    verify_dir_permissions_private(&config.pin_root)?;
    Ok(())
}

fn create_private_pin_dir(pin_root: &Path) -> Result<(), SensorError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(pin_root) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(SensorError::KernelProbe {
            path: pin_root.display().to_string(),
            detail: format!("create bpffs pin dir failed: {err}"),
        }),
    }
}

pub fn pin_target_path(config: &BpffsLoaderConfig, name: &str) -> Result<PathBuf, SensorError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed != name
        || trimmed == "."
        || trimmed == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(SensorError::KernelProbe {
            path: name.to_string(),
            detail: "invalid bpffs pin leaf name".into(),
        });
    }
    let target = config.pin_root.join(name);
    if fs::symlink_metadata(&target).is_ok() && !config.allow_existing_grdr_pin {
        return Err(SensorError::KernelProbe {
            path: target.display().to_string(),
            detail: "bpffs pin path already exists (tamper or colliding owner); refusing overwrite"
                .into(),
        });
    }
    Ok(target)
}

fn verify_dir_permissions_private(dir: &Path) -> Result<(), SensorError> {
    #[cfg(target_os = "linux")]
    {
        use std::fs::File;
        let fd = crate::kernel_trust::open_no_symlinks(
            dir,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
        .map_err(|err| SensorError::KernelProbe {
            path: dir.display().to_string(),
            detail: format!("open bpffs pin dir failed: {err}"),
        })?;
        let meta = File::from(fd)
            .metadata()
            .map_err(|err| SensorError::KernelProbe {
                path: dir.display().to_string(),
                detail: format!("stat bpffs pin dir failed: {err}"),
            })?;
        crate::fs_safe::verify_unix_owner_and_mode(
            &meta,
            crate::fs_safe::current_euid(),
            0o077,
            dir,
            "bpffs pin dir",
        )?;
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let meta = fs::symlink_metadata(dir).map_err(|err| SensorError::KernelProbe {
            path: dir.display().to_string(),
            detail: format!("stat bpffs pin dir failed: {err}"),
        })?;
        crate::fs_safe::verify_unix_owner_and_mode(
            &meta,
            crate::fs_safe::current_euid(),
            0o077,
            dir,
            "bpffs pin dir",
        )?;
    }
    let _ = dir;
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "verify opened /sys/fs/bpf directory fd uses bpffs magic via fstatfs"
)]
pub(crate) fn verify_bpffs_filesystem(path: &Path) -> Result<(), SensorError> {
    use std::os::fd::AsRawFd;
    let fd = crate::kernel_trust::open_no_symlinks(
        path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .map_err(|err| SensorError::KernelProbe {
        path: path.display().to_string(),
        detail: format!("open bpffs dir failed: {err}"),
    })?;
    // SAFETY: libc::statfs is POD zero-initialized and overwritten by fstatfs().
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: fd is an open directory descriptor and st is a writable stack struct.
    let rc = unsafe { libc::fstatfs(fd.as_raw_fd(), &raw mut st) };
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: format!("fstatfs failed: {}", std::io::Error::last_os_error()),
        });
    }
    if (st.f_type as u64) != u64::try_from(crate::bpf_uapi::BPF_FS_MAGIC).unwrap_or(0) {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: format!("expected bpffs magic, got {:#x}", st.f_type),
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn verify_bpffs_filesystem(path: &Path) -> Result<(), SensorError> {
    Err(SensorError::KernelProbe {
        path: path.display().to_string(),
        detail: "bpffs verification requires Linux".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_target_rejects_collision_unless_explicitly_enabled() {
        let root = std::env::temp_dir().join(format!("grdr-bpffs-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("existing_pin"), b"foreign").unwrap();

        let strict_cfg = BpffsLoaderConfig {
            pin_root: root.clone(),
            allow_existing_grdr_pin: false,
        };
        assert!(matches!(
            pin_target_path(&strict_cfg, "existing_pin"),
            Err(SensorError::KernelProbe { .. })
        ));
        assert!(pin_target_path(&strict_cfg, "fresh_pin").is_ok());

        let trav = BpffsLoaderConfig {
            pin_root: root.join("../escape"),
            allow_existing_grdr_pin: false,
        };
        assert!(matches!(
            ensure_bpffs_pin_dir(&trav),
            Err(SensorError::KernelProbe { .. })
        ));
        let rel = BpffsLoaderConfig {
            pin_root: PathBuf::from("relative/bpffs"),
            allow_existing_grdr_pin: false,
        };
        assert!(matches!(
            ensure_bpffs_pin_dir(&rel),
            Err(SensorError::KernelProbe { .. })
        ));

        let _ = fs::remove_dir_all(&root);
    }
}
