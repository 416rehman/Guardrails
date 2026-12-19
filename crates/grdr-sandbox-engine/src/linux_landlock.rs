// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;

use crate::SandboxError;
#[cfg(target_os = "linux")]
use crate::linux_bwrap::verify_no_symlink_chain;
pub use crate::linux_landlock_plan::{
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_MAKE_SYM, LANDLOCK_ACCESS_FS_READ_DIR,
    LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE,
    LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE, PlannedLandlockRule,
    plan_landlock_rules,
};
use crate::policy::OsContainmentSpec;

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_NET_PORT: u32 = 2;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

pub const LANDLOCK_FILE_ONLY_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockCoverage {
    None,
    FsOnly,
    FsAndNetPort,
    FsNetAndAbi6Scope,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttrV3 {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttrV5 {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttrV6 {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[cfg(target_os = "linux")]
pub struct LandlockEntry {
    pub c_path: CString,
    pub access: u64,
    pub nofollow: bool,
    pub required: bool,
}

#[cfg(not(target_os = "linux"))]
pub struct LandlockEntry;

#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::size_of::<LandlockRulesetAttrV3>() == 8);
#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::size_of::<LandlockRulesetAttrV5>() == 16);
#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::size_of::<LandlockRulesetAttrV6>() == 24);
#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::size_of::<LandlockNetPortAttr>() == 16);

pub const fn compute_landlock_coverage(
    abi: Option<u32>,
    enforce_net: bool,
    enforce_scope: bool,
) -> LandlockCoverage {
    let Some(ver) = abi else {
        return LandlockCoverage::None;
    };
    if ver >= 6 && enforce_net && enforce_scope {
        LandlockCoverage::FsNetAndAbi6Scope
    } else if ver >= 4 && enforce_net {
        LandlockCoverage::FsAndNetPort
    } else {
        LandlockCoverage::FsOnly
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "query Linux Landlock ABI version via syscall")]
pub fn probe_landlock_abi() -> Option<u32> {
    // SAFETY: passing null attr with LANDLOCK_CREATE_RULESET_VERSION queries only ABI version.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            0 as libc::c_long,
            0 as libc::c_long,
            libc::c_long::from(LANDLOCK_CREATE_RULESET_VERSION),
        )
    };
    (rc >= 1).then(|| u32::try_from(rc).ok()).flatten()
}

#[cfg(not(target_os = "linux"))]
pub fn probe_landlock_abi() -> Option<u32> {
    None
}

pub fn collect_landlock_c_paths(
    spec: &OsContainmentSpec,
) -> Result<Vec<LandlockEntry>, SandboxError> {
    #[cfg(target_os = "linux")]
    {
        for ro in &spec.read_only_paths {
            verify_no_symlink_chain(ro, "landlock read_only_paths")?;
        }
        if let Some(wd) = &spec.workdir {
            verify_no_symlink_chain(wd, "landlock workdir")?;
        }
        for rw in &spec.writable_paths {
            verify_no_symlink_chain(rw, "landlock writable_paths")?;
        }
    }
    let planned = plan_landlock_rules(spec)?;
    #[cfg(target_os = "linux")]
    {
        let mut entries = Vec::with_capacity(planned.len());
        for item in planned {
            let c_path = CString::new(item.path.as_os_str().as_bytes()).map_err(|_| {
                SandboxError::InvalidPolicy(format!("landlock NUL path: `{}`", item.path.display()))
            })?;
            entries.push(LandlockEntry {
                c_path,
                access: item.access,
                nofollow: item.nofollow,
                required: item.required,
            });
        }
        Ok(entries)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = planned;
        Ok(Vec::new())
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "create version-appropriate Landlock ruleset descriptor and apply path/net/scope rules"
)]
pub(crate) fn apply_landlock_pre_exec(
    abi: u32,
    entries: &[LandlockEntry],
    allowed_tcp_ports: &[u16],
    enforce_net_ports: bool,
    enforce_abi6_scope: bool,
) -> std::io::Result<()> {
    let mut handled_fs = (1u64 << 13).saturating_sub(1);
    if abi >= 2 {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    let handled_net = if abi >= 4 && enforce_net_ports {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };
    let scoped = if abi >= 6 && enforce_abi6_scope {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    };

    let ruleset_fd = if abi >= 6 && scoped != 0 {
        let attr = LandlockRulesetAttrV6 {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        // SAFETY: attr matches ABI v6 LandlockRulesetAttrV6 size 24.
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                (&raw const attr) as usize as libc::c_long,
                core::mem::size_of::<LandlockRulesetAttrV6>() as libc::c_long,
                0 as libc::c_long,
            )
        }
    } else if abi >= 4 && handled_net != 0 {
        let attr = LandlockRulesetAttrV5 {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        // SAFETY: attr matches ABI v4/v5 LandlockRulesetAttrV5 size 16.
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                (&raw const attr) as usize as libc::c_long,
                core::mem::size_of::<LandlockRulesetAttrV5>() as libc::c_long,
                0 as libc::c_long,
            )
        }
    } else {
        let attr = LandlockRulesetAttrV3 {
            handled_access_fs: handled_fs,
        };
        // SAFETY: attr matches ABI v1-v3 LandlockRulesetAttrV3 size 8.
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                (&raw const attr) as usize as libc::c_long,
                core::mem::size_of::<LandlockRulesetAttrV3>() as libc::c_long,
                0 as libc::c_long,
            )
        }
    };
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_c_fd = libc::c_int::try_from(ruleset_fd)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let add_res = populate_landlock_rules(
        ruleset_c_fd,
        handled_fs,
        handled_net,
        entries,
        allowed_tcp_ports,
    );
    if let Err(err) = add_res {
        // SAFETY: ruleset_c_fd is owned by this function on error path.
        unsafe {
            libc::close(ruleset_c_fd);
        }
        return Err(err);
    }
    // SAFETY: ruleset_c_fd is populated and PR_SET_NO_NEW_PRIVS is already set.
    let restrict_rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            libc::c_long::from(ruleset_c_fd),
            0 as libc::c_long,
        )
    };
    // SAFETY: ruleset_c_fd is closed unconditionally after restrict_self.
    unsafe {
        libc::close(ruleset_c_fd);
    }
    if restrict_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "add Landlock path_beneath and net_port rules before restrict_self"
)]
fn populate_landlock_rules(
    ruleset_c_fd: libc::c_int,
    handled_fs: u64,
    handled_net: u64,
    entries: &[LandlockEntry],
    allowed_tcp_ports: &[u16],
) -> std::io::Result<()> {
    for entry in entries {
        let open_flags =
            libc::O_PATH | libc::O_CLOEXEC | if entry.nofollow { libc::O_NOFOLLOW } else { 0 };
        // SAFETY: c_path is a pre-allocated NUL-terminated CString.
        let fd = unsafe { libc::open(entry.c_path.as_ptr(), open_flags) };
        if fd < 0 {
            if entry.required {
                return Err(std::io::Error::last_os_error());
            }
            continue;
        }
        // SAFETY: libc::stat is POD overwritten immediately by fstat(fd).
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: fd is an open path descriptor and st points to writable stack struct.
        if unsafe { libc::fstat(fd, &raw mut st) } < 0 {
            // SAFETY: close fd before propagating fstat error.
            unsafe {
                libc::close(fd);
            }
            return Err(std::io::Error::last_os_error());
        }
        let allowed = if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            entry.access & handled_fs
        } else {
            entry.access & handled_fs & LANDLOCK_FILE_ONLY_MASK
        };
        let add_rc = if allowed != 0 {
            let attr = LandlockPathBeneathAttr {
                allowed_access: allowed,
                parent_fd: fd,
            };
            // SAFETY: ruleset_c_fd and attr refer to valid open descriptors.
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    libc::c_long::from(ruleset_c_fd),
                    libc::c_long::from(LANDLOCK_RULE_PATH_BENEATH),
                    (&raw const attr) as usize as libc::c_long,
                    0 as libc::c_long,
                )
            }
        } else {
            0
        };
        // SAFETY: fd was opened directly above and is closed unconditionally.
        unsafe {
            libc::close(fd);
        }
        if add_rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if handled_net != 0 {
        for &port in allowed_tcp_ports {
            let net_attr = LandlockNetPortAttr {
                allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                port: u64::from(port),
            };
            // SAFETY: ruleset_c_fd is open and net_attr matches LANDLOCK_RULE_NET_PORT ABI.
            if unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    libc::c_long::from(ruleset_c_fd),
                    libc::c_long::from(LANDLOCK_RULE_NET_PORT),
                    (&raw const net_attr) as usize as libc::c_long,
                    0 as libc::c_long,
                )
            } < 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::ContainmentMode;
    use crate::policy::{LinuxNamespaceMode, PrivilegePolicy, WindowsTokenMode};

    fn sample_linux_spec(workdir: PathBuf, deny_paths: Vec<PathBuf>) -> OsContainmentSpec {
        OsContainmentSpec {
            session_id: "sess-ll".into(),
            agent_name: "agent".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: Some(workdir),
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths,
            extra_allow_env: Vec::new(),
            strip_secret_env: true,
            extra_env: Vec::new(),
            memory_limit_bytes: 0,
            active_process_limit: 0,
            privilege: PrivilegePolicy::DropAll,
            linux_namespace: LinuxNamespaceMode::Direct,
            cgroup_dir: None,
            seccomp_denied_syscalls: Vec::new(),
            max_seccomp_rules: 64,
            unshare_network: true,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: None,
            windows_token: WindowsTokenMode::Restricted,
        }
    }

    #[test]
    fn landlock_plan_sets_file_only_access_on_dev_null_and_rejects_deny_overlap() {
        let workdir = std::env::temp_dir().join(format!("grdr-ll-plan-{}", std::process::id()));
        let spec = sample_linux_spec(workdir.clone(), Vec::new());
        let rules = plan_landlock_rules(&spec).unwrap();
        let dev_null = rules
            .iter()
            .find(|r| r.path == Path::new("/dev/null"))
            .unwrap();
        assert_eq!(dev_null.access & LANDLOCK_ACCESS_FS_READ_DIR, 0);
        assert_eq!(
            dev_null.access,
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE
        );
        assert!(
            rules
                .iter()
                .any(|r| r.path == workdir && r.nofollow && r.required)
        );

        let overlap = sample_linux_spec(workdir.clone(), vec![workdir.join(".env")]);
        assert!(matches!(
            plan_landlock_rules(&overlap),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let etc_deny = sample_linux_spec(workdir, vec![PathBuf::from("/etc/shadow")]);
        let etc_rules = plan_landlock_rules(&etc_deny).unwrap();
        assert!(!etc_rules.iter().any(|r| r.path == Path::new("/etc")));
        assert!(etc_rules.iter().any(|r| r.path == Path::new("/etc/ssl")));

        assert_eq!(
            compute_landlock_coverage(None, true, true),
            LandlockCoverage::None
        );
        assert_eq!(
            compute_landlock_coverage(Some(4), true, true),
            LandlockCoverage::FsAndNetPort
        );
        assert_eq!(
            compute_landlock_coverage(Some(6), true, true),
            LandlockCoverage::FsNetAndAbi6Scope
        );
        assert_eq!(
            compute_landlock_coverage(Some(6), false, true),
            LandlockCoverage::FsOnly
        );
        assert_eq!(
            compute_landlock_coverage(Some(3), true, true),
            LandlockCoverage::FsOnly
        );
    }
}
