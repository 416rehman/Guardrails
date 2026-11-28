// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use crate::SensorError;
#[cfg(target_os = "linux")]
use crate::seccomp_fd::seccomp_ioc;
pub use crate::seccomp_fd::{
    inspect_target_fd_with_pidfd, notif_id_valid, recv_fd_scm_rights, send_fd_scm_rights,
};

pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;
pub const SECCOMP_ADDFD_FLAG_SETFD: u32 = 1 << 0;
pub const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;
pub const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;
pub const X32_SYSCALL_BIT: i32 = 0x4000_0000;

#[cfg(target_arch = "aarch64")]
pub const HOST_AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(target_arch = "x86_64")]
pub const HOST_AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const HOST_AUDIT_ARCH: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SeccompNotifAddfd {
    pub id: u64,
    pub flags: u32,
    pub srcfd: u32,
    pub newfd: u32,
    pub newfd_flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnotifyVerdict {
    DenyErrno(i32),
    ReturnValue(i64),
    InjectFd {
        target_fd_hint: Option<u32>,
        cloexec: bool,
    },
    ContinueSafeNonPointer,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SeccompBrokerStats {
    pub handled: u64,
    pub denied: u64,
    pub injected_fds: u64,
    pub rejected_toctou: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnotifyPolicy {
    pub pointer_bearing_nrs: [i32; 8],
    pub pointer_count: usize,
}

const _: () = assert!(core::mem::size_of::<SeccompData>() == 64);
const _: () = assert!(core::mem::size_of::<SeccompNotif>() == 80);
const _: () = assert!(core::mem::size_of::<SeccompNotifResp>() == 24);
const _: () = assert!(core::mem::size_of::<SeccompNotifAddfd>() == 24);

impl Default for UnotifyPolicy {
    fn default() -> Self {
        #[cfg(target_arch = "aarch64")]
        let pointer_nrs = [56, 200, 203, 221, 281, 437, 0, 0];
        #[cfg(not(target_arch = "aarch64"))]
        let pointer_nrs = [2, 42, 49, 59, 257, 322, 437, 0];
        let count = if cfg!(target_arch = "aarch64") { 6 } else { 7 };
        Self {
            pointer_bearing_nrs: pointer_nrs,
            pointer_count: count,
        }
    }
}

pub fn validate_notif_abi(notif: &SeccompNotif) -> Result<(), SensorError> {
    if HOST_AUDIT_ARCH != 0 && notif.data.arch != HOST_AUDIT_ARCH {
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: format!(
                "unexpected seccomp audit arch {:#x} (expected {:#x})",
                notif.data.arch, HOST_AUDIT_ARCH
            ),
        });
    }
    if notif.data.nr < 0 || notif.data.nr >= X32_SYSCALL_BIT {
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: format!(
                "x32 or negative seccomp syscall nr={} denied",
                notif.data.nr
            ),
        });
    }
    Ok(())
}

impl UnotifyPolicy {
    pub fn is_pointer_bearing(&self, nr: i32) -> bool {
        self.pointer_bearing_nrs
            .get(..self.pointer_count)
            .unwrap_or(&[])
            .contains(&nr)
    }

    pub fn build_response(
        &self,
        notif: &SeccompNotif,
        verdict: UnotifyVerdict,
    ) -> Result<SeccompNotifResp, SensorError> {
        match verdict {
            UnotifyVerdict::ContinueSafeNonPointer => {
                if notif.data.nr < 0 || notif.data.nr >= X32_SYSCALL_BIT {
                    return Err(SensorError::KernelProbe {
                        path: "seccomp_unotify".into(),
                        detail: format!("refusing CONTINUE on x32/negative nr={}", notif.data.nr),
                    });
                }
                if self.is_pointer_bearing(notif.data.nr) {
                    return Err(SensorError::KernelProbe {
                        path: "seccomp_unotify".into(),
                        detail: format!(
                            "refusing SECCOMP_USER_NOTIF_FLAG_CONTINUE on pointer-bearing syscall nr={}",
                            notif.data.nr
                        ),
                    });
                }
                Ok(SeccompNotifResp {
                    id: notif.id,
                    val: 0,
                    error: 0,
                    flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                })
            }
            UnotifyVerdict::DenyErrno(errno) => {
                let neg = errno.abs().saturating_neg();
                Ok(SeccompNotifResp {
                    id: notif.id,
                    val: 0,
                    error: neg,
                    flags: 0,
                })
            }
            UnotifyVerdict::ReturnValue(val) => Ok(SeccompNotifResp {
                id: notif.id,
                val,
                error: 0,
                flags: 0,
            }),
            UnotifyVerdict::InjectFd { .. } => Err(SensorError::KernelProbe {
                path: "seccomp_unotify".into(),
                detail: "InjectFd must use SECCOMP_IOCTL_NOTIF_ADDFD".into(),
            }),
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "fail-closed SECCOMP_IOCTL_NOTIF_SEND(-EPERM) before returning supervisor error"
)]
fn try_send_deny_eperm(notify_fd: i32, notif_id: u64, send_req: libc::Ioctl) {
    let mut deny = SeccompNotifResp {
        id: notif_id,
        val: 0,
        error: -libc::EPERM,
        flags: 0,
    };
    // SAFETY: sends stack SeccompNotifResp fail-closed denial for active notif_id.
    unsafe {
        libc::ioctl(notify_fd, send_req, &raw mut deny);
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "receive, inspect, and respond to one seccomp_unotify event"
)]
pub fn step_seccomp_unotify<F>(
    notify_fd: i32,
    policy: &UnotifyPolicy,
    stats: &mut SeccompBrokerStats,
    mut decide: F,
) -> Result<(), SensorError>
where
    F: FnMut(&SeccompNotif) -> UnotifyVerdict,
{
    let recv_req = seccomp_ioc(3, 0, core::mem::size_of::<SeccompNotif>());
    let send_req = seccomp_ioc(3, 1, core::mem::size_of::<SeccompNotifResp>());
    let addfd_req = seccomp_ioc(1, 3, core::mem::size_of::<SeccompNotifAddfd>());
    // SAFETY: zeroed SeccompNotif stack struct filled by SECCOMP_IOCTL_NOTIF_RECV.
    let mut notif: SeccompNotif = unsafe { core::mem::zeroed() };
    // SAFETY: notify_fd is valid seccomp notify descriptor and notif matches 80-byte ABI.
    if unsafe { libc::ioctl(notify_fd, recv_req, &raw mut notif) } != 0 {
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    if let Err(err) = validate_notif_abi(&notif) {
        try_send_deny_eperm(notify_fd, notif.id, send_req);
        stats.denied = stats.denied.saturating_add(1);
        return Err(err);
    }
    if !notif_id_valid(notify_fd, notif.id) {
        try_send_deny_eperm(notify_fd, notif.id, send_req);
        stats.rejected_toctou = stats.rejected_toctou.saturating_add(1);
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: "seccomp notification cookie expired immediately after recv".into(),
        });
    }
    let verdict = decide(&notif);
    if !notif_id_valid(notify_fd, notif.id) {
        try_send_deny_eperm(notify_fd, notif.id, send_req);
        stats.rejected_toctou = stats.rejected_toctou.saturating_add(1);
        return Err(SensorError::KernelProbe {
            path: "seccomp_unotify".into(),
            detail: "seccomp notification cookie expired before response dispatch".into(),
        });
    }
    match verdict {
        UnotifyVerdict::InjectFd {
            target_fd_hint: Some(srcfd),
            cloexec,
        } => {
            let mut add = SeccompNotifAddfd {
                id: notif.id,
                flags: SECCOMP_ADDFD_FLAG_SEND,
                srcfd,
                newfd: 0,
                newfd_flags: if cloexec {
                    u32::try_from(libc::O_CLOEXEC).unwrap_or(0)
                } else {
                    0
                },
            };
            // SAFETY: passes initialized SeccompNotifAddfd struct to SECCOMP_IOCTL_NOTIF_ADDFD.
            if unsafe { libc::ioctl(notify_fd, addfd_req, &raw mut add) } < 0 {
                let err = std::io::Error::last_os_error().to_string();
                try_send_deny_eperm(notify_fd, notif.id, send_req);
                stats.denied = stats.denied.saturating_add(1);
                return Err(SensorError::KernelProbe {
                    path: "seccomp_addfd".into(),
                    detail: err,
                });
            }
            stats.injected_fds = stats.injected_fds.saturating_add(1);
            stats.handled = stats.handled.saturating_add(1);
            return Ok(());
        }
        other => {
            let mut resp = match policy.build_response(&notif, other) {
                Ok(resp) => resp,
                Err(err) => {
                    try_send_deny_eperm(notify_fd, notif.id, send_req);
                    stats.denied = stats.denied.saturating_add(1);
                    return Err(err);
                }
            };
            if resp.error < 0 {
                stats.denied = stats.denied.saturating_add(1);
            }
            // SAFETY: passes initialized SeccompNotifResp struct to SECCOMP_IOCTL_NOTIF_SEND.
            if unsafe { libc::ioctl(notify_fd, send_req, &raw mut resp) } != 0 {
                return Err(SensorError::KernelProbe {
                    path: "seccomp_send".into(),
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }
        }
    }
    stats.handled = stats.handled.saturating_add(1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_flag_continue_on_pointer_bearing_syscalls_and_encodes_eperm() {
        let policy = UnotifyPolicy::default();
        let (connect_nr, bind_nr, execve_nr) = if cfg!(target_arch = "aarch64") {
            (203, 200, 221)
        } else {
            (42, 49, 59)
        };
        for nr in [connect_nr, bind_nr, execve_nr, 437] {
            let notif = SeccompNotif {
                id: 99,
                pid: 1234,
                flags: 0,
                data: SeccompData {
                    nr,
                    arch: 0,
                    instruction_pointer: 0,
                    args: [0; 6],
                },
            };
            assert!(matches!(
                policy.build_response(&notif, UnotifyVerdict::ContinueSafeNonPointer),
                Err(SensorError::KernelProbe { .. })
            ));
        }

        let notif_connect = SeccompNotif {
            id: 99,
            pid: 1234,
            flags: 0,
            data: SeccompData {
                nr: connect_nr,
                arch: 0,
                instruction_pointer: 0,
                args: [0; 6],
            },
        };
        let deny = policy
            .build_response(&notif_connect, UnotifyVerdict::DenyErrno(1))
            .unwrap();
        assert_eq!(deny.id, 99);
        assert_eq!(deny.error, -1);
        assert_eq!(deny.flags, 0);

        let x32_notif = SeccompNotif {
            id: 100,
            pid: 1234,
            flags: 0,
            data: SeccompData {
                nr: X32_SYSCALL_BIT | 42,
                arch: HOST_AUDIT_ARCH,
                instruction_pointer: 0,
                args: [0; 6],
            },
        };
        assert!(validate_notif_abi(&x32_notif).is_err());
        assert!(
            policy
                .build_response(&x32_notif, UnotifyVerdict::ContinueSafeNonPointer)
                .is_err()
        );
        if HOST_AUDIT_ARCH != 0 {
            let bad_arch = SeccompNotif {
                data: SeccompData {
                    nr: 1,
                    arch: 0xdead_beef,
                    ..x32_notif.data
                },
                ..x32_notif
            };
            assert!(validate_notif_abi(&bad_arch).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scm_rights_transfers_fd_across_unix_socketpair() {
        use std::os::unix::io::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, rx) = UnixStream::pair().unwrap();
        send_fd_scm_rights(a.as_raw_fd(), tx.as_raw_fd()).unwrap();
        let got_fd = recv_fd_scm_rights(b.as_raw_fd()).unwrap();
        assert!(got_fd >= 0);
        crate::seccomp_fd::close_scm_fd_for_test(got_fd);
        drop(rx);
    }
}
