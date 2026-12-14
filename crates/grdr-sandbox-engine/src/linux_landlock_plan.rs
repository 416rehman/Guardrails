// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The path rules of a Direct-mode Landlock ruleset: system directories read-only, the launch's
//! own paths as the spec names them, and of `/proc` only the contained process's own entry and the
//! host-wide files runtimes read, so it cannot list or read the entries of other processes.

use std::path::{Path, PathBuf};

use crate::SandboxError;
use crate::policy::{OsContainmentSpec, check_deny_paths_against_allowed, paths_overlap};

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const RO_ACCESS: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const RW_ACCESS: u64 = RO_ACCESS
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_TRUNCATE;
const PROC_DIR_ACCESS: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

const SYSTEM_RO_DIRS: &[&str] = &["/usr", "/bin", "/lib", "/lib64"];
/// `/etc` entries a launch keeps when a deny path falls inside `/etc`.
const ETC_ESSENTIALS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/resolv.conf",
    "/etc/hosts",
];
/// The ruleset is built in the child just before exec, so `/proc/self` opens the contained
/// process's own `/proc/<pid>` directory. Entries of other processes, their `environ` included,
/// stay out of reach. Running `/proc/self/exe` resolves to the program file, whose own folder
/// rule decides. A process the contained one starts later has another pid, so its own entry is
/// not reachable: a direct launch reports that, and a bwrap launch mounts a private `/proc`.
const PROC_OWN_DIRS: &[&str] = &["/proc/self", "/proc/thread-self"];
/// The process may rename itself (`grdr_peer_os::process_name`); no other own entry is writable.
const PROC_OWN_WRITABLE_FILES: &[&str] = &["/proc/self/comm"];
const PROC_COMM_ACCESS: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
/// Host-wide `/proc` entries that hold no data of another process.
const PROC_HOST_DIRS: &[&str] = &["/proc/sys"];
const PROC_HOST_FILES: &[&str] = &[
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/loadavg",
    "/proc/uptime",
    "/proc/version",
    "/proc/filesystems",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedLandlockRule {
    pub path: PathBuf,
    pub access: u64,
    pub nofollow: bool,
    pub required: bool,
}

pub fn plan_landlock_rules(
    spec: &OsContainmentSpec,
) -> Result<Vec<PlannedLandlockRule>, SandboxError> {
    let mut rules = Vec::new();
    for sys_ro in SYSTEM_RO_DIRS {
        let p = Path::new(sys_ro);
        if let Some(deny) = spec.deny_paths.iter().find(|d| paths_overlap(p, d)) {
            return Err(SandboxError::InvalidPolicy(format!(
                "landlock: deny_path `{}` overlaps required system RO directory `{sys_ro}`",
                deny.display()
            )));
        }
        push_system_rule(&mut rules, p, RO_ACCESS);
    }
    plan_proc_rules(&mut rules);

    let etc_path = Path::new("/etc");
    if spec.deny_paths.iter().any(|d| paths_overlap(etc_path, d)) {
        for sub in ETC_ESSENTIALS {
            let p = Path::new(sub);
            if !spec.deny_paths.iter().any(|d| paths_overlap(p, d)) {
                push_system_rule(&mut rules, p, RO_ACCESS);
            }
        }
    } else {
        push_system_rule(&mut rules, etc_path, RO_ACCESS);
    }

    let dev_null = Path::new("/dev/null");
    if spec.deny_paths.iter().any(|d| paths_overlap(dev_null, d)) {
        return Err(SandboxError::InvalidPolicy(
            "landlock: deny_paths cannot block /dev/null".into(),
        ));
    }
    push_system_rule(
        &mut rules,
        dev_null,
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
    );

    let mut user_allowed: Vec<&Path> = Vec::new();
    for ro in &spec.read_only_paths {
        user_allowed.push(ro.as_path());
        push_user_rule(&mut rules, ro, RO_ACCESS);
    }
    if let Some(dir) = &spec.workdir {
        user_allowed.push(dir.as_path());
        push_user_rule(&mut rules, dir, RW_ACCESS);
    }
    for rw in &spec.writable_paths {
        user_allowed.push(rw.as_path());
        push_user_rule(&mut rules, rw, RW_ACCESS);
    }
    check_deny_paths_against_allowed(&spec.deny_paths, &user_allowed, "landlock")?;
    Ok(rules)
}

/// `/proc` symlinks are followed on purpose: `/proc/self` must resolve to the process's own entry.
fn plan_proc_rules(rules: &mut Vec<PlannedLandlockRule>) {
    for dir in PROC_OWN_DIRS {
        push_system_rule(rules, Path::new(dir), PROC_DIR_ACCESS);
    }
    for file in PROC_OWN_WRITABLE_FILES {
        push_system_rule(rules, Path::new(file), PROC_COMM_ACCESS);
    }
    for dir in PROC_HOST_DIRS {
        push_system_rule(rules, Path::new(dir), PROC_DIR_ACCESS);
    }
    for file in PROC_HOST_FILES {
        push_system_rule(rules, Path::new(file), LANDLOCK_ACCESS_FS_READ_FILE);
    }
}

/// A system path the host may not have, opened through symlinks.
fn push_system_rule(rules: &mut Vec<PlannedLandlockRule>, path: &Path, access: u64) {
    rules.push(PlannedLandlockRule {
        path: path.to_path_buf(),
        access,
        nofollow: false,
        required: false,
    });
}

/// A path the spec names, which must exist and must not be a symlink.
fn push_user_rule(rules: &mut Vec<PlannedLandlockRule>, path: &Path, access: u64) {
    rules.push(PlannedLandlockRule {
        path: path.to_path_buf(),
        access,
        nofollow: true,
        required: true,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ContainmentMode;
    use crate::policy::{LinuxNamespaceMode, PrivilegePolicy, WindowsTokenMode};

    fn spec(workdir: PathBuf) -> OsContainmentSpec {
        OsContainmentSpec {
            session_id: "sess-ll-proc".into(),
            agent_name: "agent".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: Some(workdir),
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths: Vec::new(),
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
            unshare_network: false,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: None,
            windows_token: WindowsTokenMode::Restricted,
        }
    }

    /// True when some rule grants `access` on `path` or a directory above it.
    fn grants(rules: &[PlannedLandlockRule], path: &Path, access: u64) -> bool {
        rules
            .iter()
            .any(|rule| path.starts_with(&rule.path) && rule.access & access == access)
    }

    #[test]
    fn proc_is_scoped_to_the_process_itself_and_host_wide_files() {
        let rules = plan_landlock_rules(&spec(PathBuf::from("/srv/work"))).unwrap();
        assert!(!rules.iter().any(|rule| rule.path == Path::new("/proc")));
        for other in [
            "/proc/1/environ",
            "/proc/4242/environ",
            "/proc/4242/cmdline",
        ] {
            assert!(
                !grants(&rules, Path::new(other), LANDLOCK_ACCESS_FS_READ_FILE),
                "{other} must stay unreadable"
            );
        }
        assert!(!grants(
            &rules,
            Path::new("/proc"),
            LANDLOCK_ACCESS_FS_READ_DIR
        ));
        assert!(grants(
            &rules,
            Path::new("/proc/self/status"),
            LANDLOCK_ACCESS_FS_READ_FILE
        ));
        assert!(grants(
            &rules,
            Path::new("/proc/self/fd"),
            LANDLOCK_ACCESS_FS_READ_DIR
        ));
        assert!(grants(
            &rules,
            Path::new("/proc/self/comm"),
            LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE
        ));
        for own in [
            "/proc/self/mem",
            "/proc/self/attr/current",
            "/proc/self/oom_score_adj",
        ] {
            assert!(
                !grants(&rules, Path::new(own), LANDLOCK_ACCESS_FS_WRITE_FILE),
                "{own} must stay read-only"
            );
        }
        assert!(!grants(
            &rules,
            Path::new("/proc/self/exe"),
            LANDLOCK_ACCESS_FS_EXECUTE
        ));
        assert!(grants(
            &rules,
            Path::new("/proc/sys/kernel/osrelease"),
            LANDLOCK_ACCESS_FS_READ_FILE
        ));
        assert!(grants(
            &rules,
            Path::new("/proc/cpuinfo"),
            LANDLOCK_ACCESS_FS_READ_FILE
        ));
        assert!(!grants(
            &rules,
            Path::new("/proc/sys/kernel/osrelease"),
            LANDLOCK_ACCESS_FS_WRITE_FILE
        ));
        assert!(
            rules
                .iter()
                .filter(|rule| rule.path.starts_with("/proc"))
                .all(|rule| !rule.nofollow && !rule.required)
        );
    }
}
