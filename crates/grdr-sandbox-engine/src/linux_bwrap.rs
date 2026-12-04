// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::SandboxError;
use crate::policy::{
    OsContainmentSpec, check_deny_paths_against_allowed, normalize_lexical_or_canon, paths_overlap,
};

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupV2Plan {
    pub dir: PathBuf,
    pub memory_max_bytes: Option<u64>,
    pub pids_max: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedLandlockRule {
    pub path: PathBuf,
    pub access: u64,
    pub nofollow: bool,
    pub required: bool,
}

pub fn build_cgroup_plan(spec: &OsContainmentSpec) -> Option<CgroupV2Plan> {
    let dir = spec.cgroup_dir.as_ref()?;
    Some(CgroupV2Plan {
        dir: dir.clone(),
        memory_max_bytes: (spec.memory_limit_bytes > 0).then_some(spec.memory_limit_bytes),
        pids_max: (spec.active_process_limit > 0).then_some(spec.active_process_limit),
    })
}

pub fn validate_cgroup_v2_dir_in(dir: &Path, allowed_root: &Path) -> Result<(), SandboxError> {
    let raw = dir.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(SandboxError::InvalidPolicy(
            "cgroup_dir cannot be empty or contain NUL".into(),
        ));
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SandboxError::InvalidPolicy(format!(
            "cgroup_dir `{}` cannot contain `..` traversal",
            dir.display()
        )));
    }
    if let Ok(root_meta) = fs::symlink_metadata(allowed_root)
        && root_meta.file_type().is_symlink()
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "cgroup allowed_root `{}` cannot be a symlink",
            allowed_root.display()
        )));
    }

    let norm_dir = normalize_lexical_or_canon(dir);
    let norm_root = normalize_lexical_or_canon(allowed_root);
    if !norm_dir.starts_with(&norm_root) || norm_dir == norm_root {
        return Err(SandboxError::InvalidPolicy(format!(
            "cgroup_dir `{}` must stay strictly inside `{}`",
            dir.display(),
            allowed_root.display()
        )));
    }

    let suffix = norm_dir
        .strip_prefix(&norm_root)
        .or_else(|_| dir.strip_prefix(allowed_root))
        .map_err(|_| {
            SandboxError::InvalidPolicy(format!(
                "cgroup_dir `{}` must stay strictly inside `{}`",
                dir.display(),
                allowed_root.display()
            ))
        })?;

    let mut cur = if allowed_root.exists() {
        norm_root
    } else {
        allowed_root.to_path_buf()
    };
    for comp in suffix.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "cgroup_dir `{}` contains symlink `{}`",
                dir.display(),
                cur.display()
            )));
        }
    }
    Ok(())
}

pub fn prepare_cgroup_v2_dir(plan: &CgroupV2Plan, allowed_root: &Path) -> Result<(), SandboxError> {
    validate_cgroup_v2_dir_in(&plan.dir, allowed_root)?;
    if !plan.dir.exists() {
        fs::create_dir_all(&plan.dir).map_err(|err| {
            SandboxError::ContainmentSetup(format!(
                "create cgroup v2 dir `{}`: {err}",
                plan.dir.display()
            ))
        })?;
    }
    if let Some(mem) = plan.memory_max_bytes {
        fs::write(plan.dir.join("memory.max"), format!("{mem}\n")).map_err(|err| {
            SandboxError::ContainmentSetup(format!("write cgroup memory.max: {err}"))
        })?;
    }
    if let Some(pids) = plan.pids_max {
        fs::write(plan.dir.join("pids.max"), format!("{pids}\n")).map_err(|err| {
            SandboxError::ContainmentSetup(format!("write cgroup pids.max: {err}"))
        })?;
    }
    Ok(())
}

pub fn attach_pid_to_cgroup_v2(dir: &Path, pid: u32) -> Result<(), SandboxError> {
    fs::write(dir.join("cgroup.procs"), format!("{pid}\n"))
        .map_err(|err| SandboxError::ContainmentSetup(format!("write cgroup.procs: {err}")))
}

pub fn find_safe_executable(names: &[&str]) -> Option<PathBuf> {
    find_trusted_executable(names, false)
}

pub fn find_trusted_executable(names: &[&str], allow_path_fallback: bool) -> Option<PathBuf> {
    for name in names {
        for base in ["/usr/bin", "/bin", "/usr/local/bin"] {
            let candidate = Path::new(base).join(name);
            if is_verified_executable(&candidate) {
                return Some(candidate);
            }
        }
        if allow_path_fallback && let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if is_verified_executable(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn is_verified_executable(candidate: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = crate::linux_sys::current_euid();
        if meta.uid() != 0 && meta.uid() != euid {
            return false;
        }
        if (meta.permissions().mode() & 0o022) != 0 {
            return false;
        }
        if let Some(parent) = candidate.parent()
            && let Ok(pmeta) = fs::symlink_metadata(parent)
            && ((pmeta.uid() != 0 && pmeta.uid() != euid)
                || (pmeta.permissions().mode() & 0o022) != 0)
        {
            return false;
        }
    }
    true
}

pub fn build_systemd_scope_args(
    session_id: &str,
    mem_bytes: u64,
    pids_max: u32,
    program: &str,
    args: &[String],
    use_user_bus: bool,
) -> Vec<String> {
    let clean_session: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let unit = if clean_session.is_empty() {
        "grdr-run-session.scope".to_string()
    } else {
        format!("grdr-run-{clean_session}.scope")
    };
    let mut out = Vec::new();
    if use_user_bus {
        out.push("--user".into());
    }
    out.push("--scope".into());
    out.push("--collect".into());
    out.push("--quiet".into());
    out.push(format!("--unit={unit}"));
    if mem_bytes > 0 {
        out.push(format!("-pMemoryMax={mem_bytes}"));
    }
    if pids_max > 0 {
        out.push(format!("-pTasksMax={pids_max}"));
    }
    out.push("--".into());
    out.push(program.to_string());
    out.extend(args.iter().cloned());
    out
}

pub fn plan_landlock_rules(
    spec: &OsContainmentSpec,
) -> Result<Vec<PlannedLandlockRule>, SandboxError> {
    let ro_access =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    let rw_access = ro_access
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SYM
        | LANDLOCK_ACCESS_FS_TRUNCATE;

    let mut rules = Vec::new();
    for sys_ro in ["/usr", "/bin", "/lib", "/lib64", "/proc"] {
        let p = Path::new(sys_ro);
        if let Some(deny) = spec.deny_paths.iter().find(|d| paths_overlap(p, d)) {
            return Err(SandboxError::InvalidPolicy(format!(
                "landlock: deny_path `{}` overlaps required system RO directory `{sys_ro}`",
                deny.display()
            )));
        }
        push_ll_rule(&mut rules, p.to_path_buf(), ro_access, false, false);
    }

    let etc_path = Path::new("/etc");
    if spec.deny_paths.iter().any(|d| paths_overlap(etc_path, d)) {
        for sub in [
            "/etc/ld.so.cache",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/resolv.conf",
            "/etc/hosts",
        ] {
            let p = Path::new(sub);
            if !spec.deny_paths.iter().any(|d| paths_overlap(p, d)) {
                push_ll_rule(&mut rules, p.to_path_buf(), ro_access, false, false);
            }
        }
    } else {
        push_ll_rule(&mut rules, etc_path.to_path_buf(), ro_access, false, false);
    }

    let dev_null = Path::new("/dev/null");
    if spec.deny_paths.iter().any(|d| paths_overlap(dev_null, d)) {
        return Err(SandboxError::InvalidPolicy(
            "landlock: deny_paths cannot block /dev/null".into(),
        ));
    }
    push_ll_rule(
        &mut rules,
        dev_null.to_path_buf(),
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        false,
        false,
    );

    let mut user_allowed: Vec<&Path> = Vec::new();
    for ro in &spec.read_only_paths {
        user_allowed.push(ro.as_path());
        push_ll_rule(&mut rules, ro.clone(), ro_access, true, true);
    }
    if let Some(dir) = &spec.workdir {
        user_allowed.push(dir.as_path());
        push_ll_rule(&mut rules, dir.clone(), rw_access, true, true);
    }
    for rw in &spec.writable_paths {
        user_allowed.push(rw.as_path());
        push_ll_rule(&mut rules, rw.clone(), rw_access, true, true);
    }
    check_deny_paths_against_allowed(&spec.deny_paths, &user_allowed, "landlock")?;
    Ok(rules)
}

fn push_ll_rule(
    rules: &mut Vec<PlannedLandlockRule>,
    path: PathBuf,
    access: u64,
    nofollow: bool,
    required: bool,
) {
    rules.push(PlannedLandlockRule {
        path,
        access,
        nofollow,
        required,
    });
}

pub(crate) fn verify_no_symlink_chain(path: &Path, context: &str) -> Result<(), SandboxError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SandboxError::InvalidPolicy(format!(
            "bwrap: {context} `{}` cannot contain `..` traversal",
            path.display()
        )));
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if cur == Path::new("/") || cur.as_os_str().is_empty() {
            continue;
        }
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "bwrap: {context} `{}` failed stat at `{}`: {err}",
                    path.display(),
                    cur.display()
                )));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(SandboxError::InvalidPolicy(format!(
                "bwrap: {context} `{}` traverses symlink component `{}`",
                path.display(),
                cur.display()
            )));
        }
    }
    Ok(())
}

pub fn build_bwrap_args(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    seccomp_fd: Option<i32>,
    check_host_paths: bool,
) -> Result<Vec<String>, SandboxError> {
    if program.trim().is_empty() || program.contains('\0') {
        return Err(SandboxError::EmptyProgram);
    }
    let mut bwrap_args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--new-session".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
    ];
    if spec.unshare_network || spec.mode == crate::ContainmentMode::WorkspaceContained {
        bwrap_args.push("--unshare-net".into());
    }
    if let Some(fd) = seccomp_fd {
        bwrap_args.push("--seccomp".into());
        bwrap_args.push(fd.to_string());
    }

    let sys_ro_dirs = [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ssl",
    ];
    let mut bound_paths: Vec<PathBuf> = Vec::new();
    for sys_ro in sys_ro_dirs {
        let p = Path::new(sys_ro);
        if spec.deny_paths.iter().any(|d| paths_overlap(p, d)) {
            return Err(SandboxError::InvalidPolicy(format!(
                "bwrap: deny_path overlaps required system bind `{sys_ro}`"
            )));
        }
        if !check_host_paths || p.exists() {
            bwrap_args.push("--ro-bind".into());
            bwrap_args.push(sys_ro.into());
            bwrap_args.push(sys_ro.into());
            bound_paths.push(p.to_path_buf());
        }
    }
    bwrap_args.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
    ]);

    let mut seen_ro: Vec<PathBuf> = Vec::new();
    for ro in &spec.read_only_paths {
        if check_host_paths {
            verify_no_symlink_chain(ro, "read_only_paths")?;
        }
        let norm = normalize_lexical_or_canon(ro);
        if (!check_host_paths || ro.exists()) && !seen_ro.contains(&norm) {
            let s = ro.to_string_lossy().into_owned();
            bwrap_args.extend(["--ro-bind".into(), s.clone(), s]);
            bound_paths.push(ro.clone());
            seen_ro.push(norm);
        }
    }
    let mut seen_rw: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &spec.workdir {
        if check_host_paths {
            verify_no_symlink_chain(dir, "workdir")?;
        }
        let s = dir.to_string_lossy().into_owned();
        bwrap_args.extend(["--bind".into(), s.clone(), s]);
        bound_paths.push(dir.clone());
        seen_rw.push(normalize_lexical_or_canon(dir));
    }
    for rw in &spec.writable_paths {
        if check_host_paths {
            verify_no_symlink_chain(rw, "writable_paths")?;
        }
        let norm = normalize_lexical_or_canon(rw);
        if (!check_host_paths || rw.exists()) && !seen_rw.contains(&norm) {
            let s = rw.to_string_lossy().into_owned();
            bwrap_args.extend(["--bind".into(), s.clone(), s]);
            bound_paths.push(rw.clone());
            seen_rw.push(norm);
        }
    }

    let bound_refs: Vec<&Path> = bound_paths.iter().map(PathBuf::as_path).collect();
    for deny in &spec.deny_paths {
        let norm_deny = normalize_lexical_or_canon(deny);
        let strict_inside = bound_refs.iter().any(|allowed| {
            let norm_a = normalize_lexical_or_canon(allowed);
            norm_deny != norm_a && norm_deny.starts_with(&norm_a)
        });
        let reverse_or_equal = bound_refs.iter().any(|allowed| {
            let norm_a = normalize_lexical_or_canon(allowed);
            norm_a == norm_deny || norm_a.starts_with(&norm_deny)
        });
        if reverse_or_equal {
            check_deny_paths_against_allowed(std::slice::from_ref(deny), &bound_refs, "bwrap")?;
        }
        if strict_inside {
            let deny_str = deny.to_string_lossy().into_owned();
            if check_host_paths {
                verify_no_symlink_chain(deny, "deny_path")?;
                let meta = fs::symlink_metadata(deny).map_err(|_| {
                    SandboxError::InvalidPolicy(format!(
                        "bwrap: deny_path `{}` inside workspace does not exist and cannot be safely masked",
                        deny.display()
                    ))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "bwrap: deny_path `{}` cannot be a symlink",
                        deny.display()
                    )));
                }
                if meta.is_dir() {
                    bwrap_args.extend(["--tmpfs".into(), deny_str]);
                } else {
                    bwrap_args.extend(["--ro-bind".into(), "/dev/null".into(), deny_str]);
                }
            } else {
                bwrap_args.extend(["--tmpfs".into(), deny_str]);
            }
        }
    }

    bwrap_args.push("--".into());
    bwrap_args.push(program.to_string());
    bwrap_args.extend(args.iter().cloned());
    Ok(bwrap_args)
}
