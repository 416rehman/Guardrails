// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::path::Path;

use crate::SensorError;
use crate::bpf_uapi::BpfRawInsn;
#[cfg(target_os = "linux")]
use crate::bpf_uapi::{
    BPF_LINK_CREATE, BPF_LINK_UPDATE, BPF_MAP_CREATE, BPF_MAP_UPDATE_ELEM, BPF_OBJ_GET,
    BPF_OBJ_GET_INFO_BY_FD, BPF_OBJ_PIN, BPF_PROG_LOAD, BpfLinkCreateAttr, BpfLinkUpdateAttr,
    BpfMapCreateAttr, BpfMapElemAttr, BpfMapInfo, BpfObjAttr, BpfObjInfoAttr, BpfProgLoadAttr,
    encode_bpf_name,
};
#[cfg(target_os = "linux")]
use crate::bpffs::verify_bpffs_filesystem;
pub use crate::bpffs::{
    BpfPinState, BpffsLoaderConfig, DEFAULT_BPFFS_PIN_ROOT, PinnedHandleSummary,
    ensure_bpffs_pin_dir, pin_target_path,
};
#[cfg(target_os = "linux")]
use crate::fs_safe::verify_ancestor_chain_non_symlink;

#[derive(Debug)]
pub struct OwnedBpfFd {
    fd: i32,
}

impl OwnedBpfFd {
    pub fn from_raw_fd(fd: i32) -> Result<Self, SensorError> {
        if fd < 0 {
            return Err(SensorError::KernelProbe {
                path: "bpf-fd".into(),
                detail: "negative BPF file descriptor".into(),
            });
        }
        Ok(Self { fd })
    }

    pub const fn as_raw_fd(&self) -> i32 {
        self.fd
    }
}

#[cfg(unix)]
impl Drop for OwnedBpfFd {
    #[allow(unsafe_code, reason = "close owned BPF/epoll file descriptor on drop")]
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: self.fd is exclusively owned by this OwnedBpfFd and positive.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn raw_u32_fd(fd: &OwnedBpfFd, context: &str) -> Result<u32, SensorError> {
    u32::try_from(fd.as_raw_fd()).map_err(|_| SensorError::KernelProbe {
        path: context.into(),
        detail: "negative BPF descriptor".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "invoke Linux SYS_bpf BPF_MAP_CREATE for maps and ringbufs"
)]
pub fn bpf_map_create(
    map_type: u32,
    name: &str,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> Result<OwnedBpfFd, SensorError> {
    // SAFETY: zeroed POD attr initialized only for BPF_MAP_CREATE fields.
    let mut attr: BpfMapCreateAttr = unsafe { core::mem::zeroed() };
    attr.map_type = map_type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = max_entries;
    attr.map_name = encode_bpf_name(name);
    // SAFETY: attr points to initialized stack BpfMapCreateAttr matching kernel struct size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfMapCreateAttr>() as libc::c_long,
        )
    };
    let raw_fd = i32::try_from(fd).map_err(|_| SensorError::KernelProbe {
        path: name.into(),
        detail: "bpf_map_create fd overflow".into(),
    })?;
    if raw_fd < 0 {
        return Err(SensorError::KernelProbe {
            path: name.into(),
            detail: format!("BPF_MAP_CREATE failed: {}", std::io::Error::last_os_error()),
        });
    }
    OwnedBpfFd::from_raw_fd(raw_fd)
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_map_create(
    _map_type: u32,
    name: &str,
    _key_size: u32,
    _value_size: u32,
    _max_entries: u32,
) -> Result<OwnedBpfFd, SensorError> {
    Err(SensorError::KernelProbe {
        path: name.into(),
        detail: "BPF_MAP_CREATE unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "query BPF map key_size/value_size via BPF_OBJ_GET_INFO_BY_FD"
)]
pub fn bpf_map_query_info(map: &OwnedBpfFd) -> Result<BpfMapInfo, SensorError> {
    // SAFETY: zeroed POD structs initialized before BPF_OBJ_GET_INFO_BY_FD.
    let mut info: BpfMapInfo = unsafe { core::mem::zeroed() };
    // SAFETY: zeroed POD attr populated with valid map fd and info pointer.
    let mut attr: BpfObjInfoAttr = unsafe { core::mem::zeroed() };
    attr.bpf_fd = raw_u32_fd(map, "bpf-map-info")?;
    attr.info_len = u32::try_from(core::mem::size_of::<BpfMapInfo>()).unwrap_or(40);
    attr.info = (&raw mut info) as usize as u64;
    // SAFETY: attr and info stay alive synchronously across SYS_bpf.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfObjInfoAttr>() as libc::c_long,
        )
    };
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: "bpf-map-info".into(),
            detail: format!(
                "BPF_OBJ_GET_INFO_BY_FD failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(info)
}

#[cfg(target_os = "linux")]
fn verify_pin_path_safe(pin_path: &Path) -> Result<(), SensorError> {
    if pin_path.as_os_str().is_empty() {
        return Err(SensorError::KernelProbe {
            path: String::new(),
            detail: "bpffs pin path cannot be empty".into(),
        });
    }
    if pin_path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(SensorError::KernelProbe {
            path: pin_path.display().to_string(),
            detail: "bpffs pin path cannot contain `.` or `..` traversal".into(),
        });
    }
    let parent = pin_path.parent().ok_or_else(|| SensorError::KernelProbe {
        path: pin_path.display().to_string(),
        detail: "bpffs pin path requires parent directory".into(),
    })?;
    verify_ancestor_chain_non_symlink(pin_path, true, "bpffs pin")?;
    verify_bpffs_filesystem(parent)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "invoke Linux SYS_bpf BPF_MAP_UPDATE_ELEM")]
pub fn bpf_map_update_bytes(
    map: &OwnedBpfFd,
    key: &[u8],
    value: &[u8],
    flags: u64,
) -> Result<(), SensorError> {
    if key.is_empty() || value.is_empty() {
        return Err(SensorError::KernelProbe {
            path: "bpf-map".into(),
            detail: "BPF map key and value slices must be non-empty".into(),
        });
    }
    let info = bpf_map_query_info(map)?;
    let expected_key = usize::try_from(info.key_size).unwrap_or(0);
    let expected_val = usize::try_from(info.value_size).unwrap_or(0);
    if key.len() != expected_key || value.len() != expected_val {
        return Err(SensorError::KernelProbe {
            path: "bpf-map".into(),
            detail: format!(
                "BPF map slice size mismatch: got key={} val={}, expected key={expected_key} val={expected_val}",
                key.len(),
                value.len()
            ),
        });
    }
    // SAFETY: zeroed POD attr referencing valid caller key/value byte slices synchronously during syscall.
    let mut attr: BpfMapElemAttr = unsafe { core::mem::zeroed() };
    attr.map_fd = raw_u32_fd(map, "bpf-map")?;
    attr.key = key.as_ptr() as usize as u64;
    attr.value_or_next = value.as_ptr() as usize as u64;
    attr.flags = flags;
    // SAFETY: key and value slices remain alive and immutable throughout sys_bpf call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfMapElemAttr>() as libc::c_long,
        )
    };
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: "bpf-map".into(),
            detail: format!(
                "BPF_MAP_UPDATE_ELEM failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_map_update_bytes(
    _map: &OwnedBpfFd,
    key: &[u8],
    value: &[u8],
    _flags: u64,
) -> Result<(), SensorError> {
    if key.is_empty() || value.is_empty() {
        return Err(SensorError::KernelProbe {
            path: "bpf-map".into(),
            detail: "BPF map key and value slices must be non-empty".into(),
        });
    }
    Err(SensorError::KernelProbe {
        path: "bpf-map".into(),
        detail: "BPF_MAP_UPDATE_ELEM unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "pin BPF object to verified non-symlink bpffs directory"
)]
pub fn bpf_obj_pin(fd: &OwnedBpfFd, pin_path: &Path) -> Result<PinnedHandleSummary, SensorError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    verify_pin_path_safe(pin_path)?;
    let name = pin_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SensorError::KernelProbe {
            path: pin_path.display().to_string(),
            detail: "pin path must end with valid UTF-8 leaf filename".into(),
        })?
        .to_string();
    let c_path =
        CString::new(pin_path.as_os_str().as_bytes()).map_err(|_| SensorError::KernelProbe {
            path: pin_path.display().to_string(),
            detail: "pin path contains NUL".into(),
        })?;
    // SAFETY: zeroed POD attr pointing to NUL-terminated c_path.
    let mut attr: BpfObjAttr = unsafe { core::mem::zeroed() };
    attr.pathname = c_path.as_ptr() as usize as u64;
    attr.bpf_fd = raw_u32_fd(fd, "bpf-pin")?;
    // SAFETY: sys_bpf(BPF_OBJ_PIN) reads pathname synchronously before c_path is dropped.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_PIN,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfObjAttr>() as libc::c_long,
        )
    };
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: pin_path.display().to_string(),
            detail: format!("BPF_OBJ_PIN failed: {}", std::io::Error::last_os_error()),
        });
    }
    Ok(PinnedHandleSummary {
        name,
        pin_path: pin_path.to_path_buf(),
        state: BpfPinState::Pinned,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_obj_pin(_fd: &OwnedBpfFd, pin_path: &Path) -> Result<PinnedHandleSummary, SensorError> {
    Err(SensorError::KernelProbe {
        path: pin_path.display().to_string(),
        detail: "BPF_OBJ_PIN unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "open existing pinned BPF object from verified bpffs pin"
)]
pub fn bpf_obj_get(pin_path: &Path) -> Result<OwnedBpfFd, SensorError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    verify_pin_path_safe(pin_path)?;
    let c_path =
        CString::new(pin_path.as_os_str().as_bytes()).map_err(|_| SensorError::KernelProbe {
            path: pin_path.display().to_string(),
            detail: "pin path contains NUL".into(),
        })?;
    // SAFETY: zeroed POD attr pointing to NUL-terminated c_path.
    let mut attr: BpfObjAttr = unsafe { core::mem::zeroed() };
    attr.pathname = c_path.as_ptr() as usize as u64;
    // SAFETY: sys_bpf(BPF_OBJ_GET) opens pinned BPF object fd synchronously.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfObjAttr>() as libc::c_long,
        )
    };
    let raw_fd = i32::try_from(fd).map_err(|_| SensorError::KernelProbe {
        path: pin_path.display().to_string(),
        detail: "bpf_obj_get fd overflow".into(),
    })?;
    if raw_fd < 0 {
        return Err(SensorError::KernelProbe {
            path: pin_path.display().to_string(),
            detail: format!("BPF_OBJ_GET failed: {}", std::io::Error::last_os_error()),
        });
    }
    OwnedBpfFd::from_raw_fd(raw_fd)
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_obj_get(pin_path: &Path) -> Result<OwnedBpfFd, SensorError> {
    Err(SensorError::KernelProbe {
        path: pin_path.display().to_string(),
        detail: "BPF_OBJ_GET unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "load verified eBPF program bytecode with Dual BSD/GPL license"
)]
pub fn bpf_prog_load(
    name: &str,
    prog_type: u32,
    expected_attach_type: u32,
    attach_btf_id: u32,
    insns: &[BpfRawInsn],
) -> Result<OwnedBpfFd, SensorError> {
    const DUAL_LIC: &[u8] = b"Dual BSD/GPL\0";
    // SAFETY: zeroed POD attr initialized with valid bytecode slice and static license.
    let mut attr: BpfProgLoadAttr = unsafe { core::mem::zeroed() };
    attr.prog_type = prog_type;
    attr.insn_cnt = u32::try_from(insns.len()).map_err(|_| SensorError::KernelProbe {
        path: name.into(),
        detail: "insn_cnt overflow".into(),
    })?;
    attr.insns = insns.as_ptr() as usize as u64;
    attr.license = DUAL_LIC.as_ptr() as usize as u64;
    attr.prog_name = encode_bpf_name(name);
    attr.expected_attach_type = expected_attach_type;
    attr.attach_btf_id = attach_btf_id;
    // SAFETY: insns and static DUAL_LIC remain valid for entire sys_bpf syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfProgLoadAttr>() as libc::c_long,
        )
    };
    let raw_fd = i32::try_from(fd).map_err(|_| SensorError::KernelProbe {
        path: name.into(),
        detail: "bpf_prog_load fd overflow".into(),
    })?;
    if raw_fd < 0 {
        return Err(SensorError::KernelProbe {
            path: name.into(),
            detail: format!("BPF_PROG_LOAD failed: {}", std::io::Error::last_os_error()),
        });
    }
    OwnedBpfFd::from_raw_fd(raw_fd)
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_prog_load(
    name: &str,
    _prog_type: u32,
    _expected_attach_type: u32,
    _attach_btf_id: u32,
    _insns: &[BpfRawInsn],
) -> Result<OwnedBpfFd, SensorError> {
    Err(SensorError::KernelProbe {
        path: name.into(),
        detail: "BPF_PROG_LOAD unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "create pinnable BPF link for loaded LSM/tracing/cgroup program"
)]
pub fn bpf_link_create(
    prog: &OwnedBpfFd,
    target_fd: u32,
    attach_type: u32,
) -> Result<OwnedBpfFd, SensorError> {
    // SAFETY: zeroed POD attr initialized with program and target descriptors.
    let mut attr: BpfLinkCreateAttr = unsafe { core::mem::zeroed() };
    attr.prog_fd = raw_u32_fd(prog, "bpf-link")?;
    attr.target_fd = target_fd;
    attr.attach_type = attach_type;
    // SAFETY: sys_bpf(BPF_LINK_CREATE) creates link descriptor synchronously.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_LINK_CREATE,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfLinkCreateAttr>() as libc::c_long,
        )
    };
    let raw_fd = i32::try_from(fd).map_err(|_| SensorError::KernelProbe {
        path: "bpf-link".into(),
        detail: "bpf_link_create fd overflow".into(),
    })?;
    if raw_fd < 0 {
        return Err(SensorError::KernelProbe {
            path: "bpf-link".into(),
            detail: format!(
                "BPF_LINK_CREATE failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    OwnedBpfFd::from_raw_fd(raw_fd)
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_link_create(
    _prog: &OwnedBpfFd,
    _target_fd: u32,
    _attach_type: u32,
) -> Result<OwnedBpfFd, SensorError> {
    Err(SensorError::KernelProbe {
        path: "bpf-link".into(),
        detail: "BPF_LINK_CREATE unavailable on non-Linux target".into(),
    })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "atomically replace pinned BPF link program without dropping enforcement"
)]
pub fn bpf_link_update(
    link: &OwnedBpfFd,
    new_prog: &OwnedBpfFd,
    old_prog: Option<&OwnedBpfFd>,
) -> Result<BpfPinState, SensorError> {
    // SAFETY: zeroed POD attr initialized with link and program fds.
    let mut attr: BpfLinkUpdateAttr = unsafe { core::mem::zeroed() };
    attr.link_fd = raw_u32_fd(link, "bpf-link")?;
    attr.new_prog_fd = raw_u32_fd(new_prog, "bpf-link")?;
    if let Some(old) = old_prog {
        attr.flags = crate::bpf_uapi::BPF_F_REPLACE;
        attr.old_prog_fd = raw_u32_fd(old, "bpf-link")?;
    }
    // SAFETY: sys_bpf(BPF_LINK_UPDATE) swaps link target program atomically in kernel.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_LINK_UPDATE,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfLinkUpdateAttr>() as libc::c_long,
        )
    };
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: "bpf-link".into(),
            detail: format!(
                "BPF_LINK_UPDATE failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(BpfPinState::Replaced)
}

#[cfg(not(target_os = "linux"))]
pub fn bpf_link_update(
    _link: &OwnedBpfFd,
    _new_prog: &OwnedBpfFd,
    _old_prog: Option<&OwnedBpfFd>,
) -> Result<BpfPinState, SensorError> {
    Err(SensorError::KernelProbe {
        path: "bpf-link".into(),
        detail: "BPF_LINK_UPDATE unavailable on non-Linux target".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_bpf_fd_rejects_negative_handles() {
        assert!(OwnedBpfFd::from_raw_fd(-1).is_err());
    }
}
