// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use grdr_model::{AssuranceLevel, InstallProfile};
use grdr_sensor_linux::probe::HostTier;

use crate::RunError;
use crate::linux_probe::LinuxContainmentPlan;
use crate::planner::ContainmentStrategy;

#[must_use]
pub fn compute_linux_assurance_level(
    strategy: ContainmentStrategy,
    plan: &LinuxContainmentPlan,
) -> AssuranceLevel {
    if strategy == ContainmentStrategy::RequestOnly || !plan.enforcement_possible {
        return AssuranceLevel::Al1Observed;
    }
    let has_full_network_fence = !plan.unshare_network_except_proxy || plan.bwrap_path.is_some();
    if strategy == ContainmentStrategy::WrapAgent
        && matches!(plan.host_tier, HostTier::T1FullEnforce)
        && has_full_network_fence
    {
        return AssuranceLevel::Al3Contained;
    }
    AssuranceLevel::Al2Guided
}

pub fn validate_host_path_canonical(field: &str, trimmed: &str) -> Result<(), RunError> {
    let p = Path::new(trimmed);
    let mut deepest_existing: Option<&Path> = None;
    for anc in p.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(RunError::InvalidPlan(format!(
                        "{field} `{trimmed}` contains symlink component `{}`",
                        anc.display()
                    )));
                }
                if deepest_existing.is_none() {
                    deepest_existing = Some(anc);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(RunError::InvalidPlan(format!(
                    "{field} `{trimmed}` stat failed: {err}"
                )));
            }
        }
    }
    if let Some(existing) = deepest_existing {
        let canon = fs::canonicalize(existing).map_err(|err| {
            RunError::InvalidPlan(format!("{field} `{trimmed}` canonicalize failed: {err}"))
        })?;
        let canon_raw = canon.to_string_lossy();
        let canon_clean = canon_raw.strip_prefix("\\\\?\\").unwrap_or(&canon_raw);
        if canon_clean != existing.to_string_lossy().as_ref() {
            return Err(RunError::InvalidPlan(format!(
                "{field} `{trimmed}` must be canonical"
            )));
        }
    }
    Ok(())
}

pub fn resolve_runtime_proxy_port(
    explicit_port: u16,
    state_dir_root: Option<&Path>,
) -> Result<u16, RunError> {
    resolve_runtime_proxy_port_for_profile(explicit_port, state_dir_root, InstallProfile::User)
}

pub fn resolve_runtime_proxy_port_for_profile(
    explicit_port: u16,
    state_dir_root: Option<&Path>,
    profile: InstallProfile,
) -> Result<u16, RunError> {
    if explicit_port > 0 {
        return Ok(explicit_port);
    }
    if profile == InstallProfile::Protected {
        return Ok(0);
    }
    if let Ok(raw) = std::env::var("GRDR_PROXY_PORT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed = trimmed.parse::<u16>().map_err(|_| {
                RunError::InvalidPlan(format!("invalid GRDR_PROXY_PORT value `{trimmed}`"))
            })?;
            if parsed == 0 {
                return Err(RunError::InvalidPlan(
                    "GRDR_PROXY_PORT must be a positive TCP port".into(),
                ));
            }
            return Ok(parsed);
        }
    }
    if let Some(root) = state_dir_root {
        ensure_private_port_dir(root)?;
        if let Some(port) = read_bounded_port_file(&root.join("proxy.port"))? {
            return Ok(port);
        }
    }
    for dir in candidate_runtime_dirs() {
        if ensure_private_port_dir(&dir).is_err() {
            continue;
        }
        let port_file = dir.join("proxy.port");
        if let Some(port) = read_bounded_port_file(&port_file)? {
            return Ok(port);
        }
    }
    Ok(0)
}

fn ensure_private_port_dir(dir: &Path) -> Result<(), RunError> {
    if dir.starts_with("/tmp") || dir.starts_with("/var/tmp") {
        return Err(RunError::InvalidPlan(format!(
            "runtime dir `{}` must not be under shared /tmp or /var/tmp",
            dir.display()
        )));
    }
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if let Ok(m) = fs::symlink_metadata(anc)
            && m.file_type().is_symlink()
        {
            return Err(RunError::InvalidPlan(format!(
                "runtime dir `{}` contains symlink ancestor `{}`",
                dir.display(),
                anc.display()
            )));
        }
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RunError::InvalidPlan(format!(
            "runtime dir `{}` must be a regular non-symlink directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = grdr_sandbox_engine::linux::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(RunError::InvalidPlan(format!(
                "runtime dir `{}` owner uid={} rejected",
                dir.display(),
                meta.uid()
            )));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(RunError::InvalidPlan(format!(
                "runtime dir `{}` cannot allow group or world permissions",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn candidate_runtime_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        dirs.push(PathBuf::from(xdg).join("grdr"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        dirs.push(
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("grdr"),
        );
    }
    dirs
}

fn read_bounded_port_file(path: &Path) -> Result<Option<u16>, RunError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RunError::InvalidPlan(format!(
            "proxy.port `{}` must be a regular non-symlink file",
            path.display()
        )));
    }
    let file = grdr_sandbox_engine::linux::open_nofollow_nonblock_ro(path).map_err(|err| {
        RunError::InvalidPlan(format!("unreadable proxy.port `{}`: {err}", path.display()))
    })?;
    let opened_meta = file.metadata().map_err(|err| {
        RunError::InvalidPlan(format!("stat proxy.port `{}`: {err}", path.display()))
    })?;
    if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
        return Err(RunError::InvalidPlan(format!(
            "proxy.port `{}` changed to non-regular file",
            path.display()
        )));
    }
    let mut buf = String::new();
    file.take(32).read_to_string(&mut buf).map_err(|err| {
        RunError::InvalidPlan(format!("invalid proxy.port `{}`: {err}", path.display()))
    })?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed.parse::<u16>().map_err(|_| {
        RunError::InvalidPlan(format!("invalid port in proxy.port `{}`", path.display()))
    })?;
    if parsed == 0 {
        return Err(RunError::InvalidPlan(format!(
            "proxy.port `{}` cannot contain port 0",
            path.display()
        )));
    }
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use grdr_sensor_linux::slot_broker::SlotRung;

    use super::*;

    fn sample_plan(host_tier: HostTier) -> LinuxContainmentPlan {
        LinuxContainmentPlan {
            strategy: ContainmentStrategy::WrapAgent,
            landlock_rw_paths: vec!["/work".into()],
            landlock_deny_paths: Vec::new(),
            seccomp_denied_syscalls: vec!["ptrace".into()],
            cgroup_memory_bytes: 0,
            cgroup_pids_max: 0,
            unshare_network_except_proxy: true,
            host_tier,
            primary_rung: SlotRung::BpfLsmEnforce,
            landlock_abi: Some(5),
            enforcement_possible: true,
            allowed_proxy_port: Some(18080),
            bwrap_path: Some("/usr/bin/bwrap".into()),
        }
    }

    #[test]
    fn only_t1_full_enforce_elevates_linux_assurance_to_al3() {
        assert_eq!(
            compute_linux_assurance_level(
                ContainmentStrategy::WrapAgent,
                &sample_plan(HostTier::T1FullEnforce)
            ),
            AssuranceLevel::Al3Contained
        );
        assert_eq!(
            compute_linux_assurance_level(
                ContainmentStrategy::WrapAgent,
                &sample_plan(HostTier::T2MixedEnforce)
            ),
            AssuranceLevel::Al2Guided
        );
        assert_eq!(
            compute_linux_assurance_level(
                ContainmentStrategy::WrapAgent,
                &sample_plan(HostTier::T3DegradedObserve)
            ),
            AssuranceLevel::Al2Guided
        );
    }
}
