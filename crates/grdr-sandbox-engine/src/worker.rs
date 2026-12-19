// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The containment specs of the workers Guardrails starts itself. The engine gets a workspace
//! launch: read-write on its data folder only, read and execute on its install folders, no
//! network, and the `engine` system-call profile. A wrapped MCP server keeps its file and network
//! access but runs without privilege gain, under the profile its command line selects, and on
//! macOS cannot touch credential stores or agent control files. The profiles are pack data
//! (`packs/lists/sandbox-worker-profiles.yaml`).

use std::path::PathBuf;

use crate::policy::{LinuxNamespaceMode, OsContainmentSpec, PrivilegePolicy, WindowsTokenMode};
use crate::seccomp_catalogue::SeccompCatalogue;
use crate::worker_profiles::{ENGINE_PROFILE, WorkerProfile, WorkerProfiles};
use crate::{ContainmentMode, SandboxError, limits};

/// Environment variables a worker keeps although the sensitive-variable policy would strip them.
const ENGINE_KEPT_ENV: &[&str] = &["RUST_LOG"];

/// The spec of `grdr-engine`, writing only to `data_dir` and running programs from
/// `install_dirs` (its own folder and the folder of every helper it starts). `helper_count` is
/// the number of helper programs it may start; on Windows the job allows the engine plus those
/// helpers and no other process.
pub fn engine_worker_spec(
    data_dir: PathBuf,
    install_dirs: Vec<PathBuf>,
    helper_count: usize,
) -> Result<OsContainmentSpec, SandboxError> {
    let profile = WorkerProfiles::embedded()?.named(ENGINE_PROFILE)?;
    let macos_seatbelt_sbpl = engine_seatbelt_profile(&data_dir, &install_dirs)?;
    Ok(OsContainmentSpec {
        session_id: "daemon-engine".into(),
        agent_name: "grdr-daemon".into(),
        mode: ContainmentMode::WorkspaceContained,
        workdir: Some(data_dir),
        writable_paths: Vec::new(),
        read_only_paths: install_dirs,
        deny_paths: Vec::new(),
        extra_allow_env: ENGINE_KEPT_ENV.iter().map(|s| (*s).to_string()).collect(),
        strip_secret_env: true,
        extra_env: Vec::new(),
        memory_limit_bytes: 0,
        active_process_limit: engine_process_cap(helper_count),
        privilege: PrivilegePolicy::DropAll,
        linux_namespace: LinuxNamespaceMode::Direct,
        cgroup_dir: None,
        seccomp_denied_syscalls: denylist(profile)?,
        max_seccomp_rules: limits::seccomp_denied_rules_max(),
        unshare_network: true,
        macos_seatbelt_sbpl,
        windows_sandbox_sid: None,
        windows_token: WindowsTokenMode::Restricted,
    })
}

/// The job's process cap for the engine and its helpers, shared by the spawn path and the
/// Windows service path. A Windows job counts processes, so the
/// cap is exact; on Linux and macOS a process cap counts threads and needs a launcher, so it is 0.
pub fn engine_process_cap(helper_count: usize) -> u32 {
    if cfg!(windows) {
        u32::try_from(helper_count.saturating_add(1)).unwrap_or(u32::MAX)
    } else {
        0
    }
}

/// The spec of the MCP server `grdr-mcp` wraps over stdio for `agent_name` in `session_id`,
/// started as `program args`.
pub fn mcp_server_spec(
    session_id: &str,
    agent_name: &str,
    program: &str,
    args: &[String],
) -> Result<OsContainmentSpec, SandboxError> {
    let profile = WorkerProfiles::embedded()?.for_mcp_server(program, args)?;
    Ok(OsContainmentSpec {
        session_id: session_id.into(),
        agent_name: agent_name.into(),
        mode: ContainmentMode::SanitizedEnv,
        workdir: None,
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
        seccomp_denied_syscalls: denylist(profile)?,
        max_seccomp_rules: limits::seccomp_denied_rules_max(),
        unshare_network: false,
        macos_seatbelt_sbpl: mcp_seatbelt_profile()?,
        windows_sandbox_sid: None,
        windows_token: WindowsTokenMode::Restricted,
    })
}

/// The syscalls `profile` denies. A list that cannot be read is an error, never an empty denylist.
fn denylist(profile: &WorkerProfile) -> Result<Vec<String>, SandboxError> {
    let denied = profile.denied_syscalls(SeccompCatalogue::embedded()?);
    if denied.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "the `{}` worker profile denies nothing",
            profile.name
        )));
    }
    Ok(denied)
}

#[cfg(target_os = "macos")]
fn utf8(path: &std::path::Path) -> Result<&str, SandboxError> {
    path.to_str()
        .ok_or_else(|| SandboxError::InvalidPolicy(format!("`{}` is not UTF-8", path.display())))
}

#[cfg(target_os = "macos")]
fn engine_seatbelt_profile(
    data_dir: &std::path::Path,
    install_dirs: &[PathBuf],
) -> Result<Option<String>, SandboxError> {
    let installs = install_dirs
        .iter()
        .map(|dir| utf8(dir))
        .collect::<Result<Vec<&str>, _>>()?;
    grdr_sensor_macos::seatbelt_worker::engine_worker_profile(utf8(data_dir)?, &installs)
        .map(Some)
        .map_err(|err| SandboxError::InvalidPolicy(err.to_string()))
}

#[cfg(not(target_os = "macos"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the macOS build generates the profile and can fail"
)]
fn engine_seatbelt_profile(
    _data_dir: &std::path::Path,
    _install_dirs: &[PathBuf],
) -> Result<Option<String>, SandboxError> {
    Ok(None)
}

/// The profile of an MCP server started from the current folder by the current account.
#[cfg(target_os = "macos")]
fn mcp_seatbelt_profile() -> Result<Option<String>, SandboxError> {
    let to_policy =
        |err: grdr_sensor_macos::MacOsSensorError| SandboxError::InvalidPolicy(err.to_string());
    let home = grdr_sensor_macos::account::account_home_dir().map_err(to_policy)?;
    let cwd = std::env::current_dir()
        .map_err(|err| SandboxError::ContainmentSetup(format!("current folder: {err}")))?;
    let cwd = cwd
        .to_str()
        .ok_or_else(|| SandboxError::InvalidPolicy(format!("`{}` is not UTF-8", cwd.display())))?;
    grdr_sensor_macos::seatbelt_worker::mcp_server_profile(&home, cwd)
        .map(Some)
        .map_err(to_policy)
}

#[cfg(not(target_os = "macos"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the macOS build generates the profile and can fail"
)]
fn mcp_seatbelt_profile() -> Result<Option<String>, SandboxError> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_seccomp::{SeccompTargetArch, build_seccomp_denylist_bpf};

    #[test]
    fn engine_process_cap_is_the_engine_plus_each_helper_on_windows_only() {
        let expected = |n: u32| if cfg!(windows) { n } else { 0 };
        assert_eq!(engine_process_cap(0), expected(1));
        assert_eq!(engine_process_cap(1), expected(2));
        assert_eq!(engine_process_cap(3), expected(4));
    }

    #[test]
    fn worker_specs_carry_their_pack_profiles_within_the_rule_limit() {
        let engine = engine_worker_spec(
            std::env::temp_dir(),
            vec![PathBuf::from("/opt/guardrails/bin")],
            0,
        )
        .unwrap();
        assert_eq!(engine.mode, ContainmentMode::WorkspaceContained);
        assert!(engine.unshare_network);
        assert!(engine.writable_paths.is_empty());
        for name in [
            "ptrace",
            "open_tree",
            "perf_event_open",
            "socket",
            "connect",
        ] {
            assert!(
                engine.seccomp_denied_syscalls.iter().any(|s| s == name),
                "{name}"
            );
        }
        assert!(engine.max_seccomp_rules >= engine.seccomp_denied_syscalls.len());
        let mcp = mcp_server_spec("sess-1", "claude-code", "npx", &["server".into()]).unwrap();
        assert_eq!(mcp.mode, ContainmentMode::SanitizedEnv);
        assert!(!mcp.unshare_network);
        assert!(!mcp.seccomp_denied_syscalls.iter().any(|s| s == "socket"));
        assert!(mcp.seccomp_denied_syscalls.iter().any(|s| s == "ptrace"));
        for spec in [&engine, &mcp] {
            for arch in [SeccompTargetArch::X86_64, SeccompTargetArch::Aarch64] {
                assert!(
                    build_seccomp_denylist_bpf(
                        &spec.seccomp_denied_syscalls,
                        arch,
                        spec.max_seccomp_rules
                    )
                    .is_ok()
                );
            }
        }
        #[cfg(target_os = "macos")]
        {
            assert!(engine.macos_seatbelt_sbpl.is_some());
            assert!(mcp.macos_seatbelt_sbpl.is_some());
        }
    }
}
