// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! The per-OS step of [`crate::spawn::prepare_contained_spawn`]: the containment each OS attaches
//! to a worker command, and every field of the spec it could not enforce.

use std::process::Command;

use grdr_schema::{WindowsChildIntegrity, WindowsChildMitigations};

use crate::SandboxError;
use crate::policy::{EnforcedMechanism, OsContainmentSpec};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::{ContainmentMode, policy::PrivilegePolicy};

/// Per-launch Windows confinement knobs for [`crate::spawn::spawn_contained_piped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsChildLaunchOptions {
    pub integrity: WindowsChildIntegrity,
    pub mitigations: WindowsChildMitigations,
    pub disable_child_processes: bool,
    pub disable_admins: bool,
    /// Set true only when the caller confirmed a live OS WFP block covers this child's identity.
    pub network_fenced_externally: bool,
}

impl Default for WindowsChildLaunchOptions {
    fn default() -> Self {
        Self {
            integrity: WindowsChildIntegrity::Low,
            mitigations: WindowsChildMitigations::Strict,
            disable_child_processes: true,
            disable_admins: true,
            network_fenced_externally: false,
        }
    }
}

impl WindowsChildLaunchOptions {
    #[must_use]
    pub const fn from_daemon_child(
        child: &grdr_schema::WindowsDaemonChild,
        has_helpers: bool,
        network_fenced_externally: bool,
    ) -> Self {
        Self {
            integrity: child.integrity,
            mitigations: child.mitigations,
            disable_child_processes: !has_helpers
                && matches!(child.mitigations, WindowsChildMitigations::Strict),
            disable_admins: !matches!(child.integrity, WindowsChildIntegrity::Inherit),
            network_fenced_externally,
        }
    }
}

/// What the platform step enforced, what it could not, and the OS objects the launch keeps.
pub(crate) struct PlatformOutcome {
    pub command: Command,
    pub mechanisms: Vec<EnforcedMechanism>,
    pub missing: Vec<String>,
    pub keep: PlatformKeep,
}

/// The OS objects that must outlive the started worker; `_profile_file` only keeps the Seatbelt file alive.
#[derive(Debug, Default)]
pub(crate) struct PlatformKeep {
    #[cfg(target_os = "macos")]
    pub _profile_file: Option<crate::macos_profile_file::SeatbeltProfileFile>,
    #[cfg(windows)]
    pub job: Option<grdr_sensor_windows::WinJobObjectHandle>,
}

/// The spec fields no spawned worker gets on Linux or macOS: they need a cgroup or a launcher
/// that wraps the process, which only [`crate::execute_contained_command`] sets up.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_unenforced(spec: &OsContainmentSpec, missing: &mut Vec<String>) {
    if spec.memory_limit_bytes > 0 || spec.active_process_limit > 0 || spec.cgroup_dir.is_some() {
        missing.push("memory and process limits are not applied to a spawned worker".into());
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn contain_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    _env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    use crate::linux_landlock::{
        LandlockCoverage, collect_landlock_c_paths, compute_landlock_coverage, probe_landlock_abi,
    };
    use crate::linux_seccomp::{SeccompTargetArch, build_seccomp_denylist_bpf};
    use crate::linux_sys::{ChildPrivilegeStep, install_linux_pre_exec};
    use crate::policy::LinuxNamespaceMode;

    let mut command = Command::new(program);
    command.args(args);
    let mut mechanisms = Vec::new();
    let mut missing = Vec::new();
    if spec.mode == ContainmentMode::ObserveOnly {
        return Ok(PlatformOutcome {
            command,
            mechanisms,
            missing,
            keep: PlatformKeep::default(),
        });
    }
    unix_unenforced(spec, &mut missing);
    if spec.linux_namespace != LinuxNamespaceMode::Direct {
        missing.push("a spawned worker runs without bubblewrap namespaces".into());
    }
    mechanisms.push(EnforcedMechanism::NoNewPrivs);
    let privileges = match spec.privilege {
        PrivilegePolicy::DropAll => {
            mechanisms.push(EnforcedMechanism::CapabilitiesDropped);
            ChildPrivilegeStep::DropCapabilities
        }
        PrivilegePolicy::Preserve => ChildPrivilegeStep::NoNewPrivs,
    };

    let seccomp = if spec.seccomp_denied_syscalls.is_empty() {
        missing.push("no seccomp denylist".into());
        None
    } else {
        let arch = SeccompTargetArch::current().ok_or_else(|| {
            SandboxError::ContainmentSetup("seccomp BPF unsupported on this CPU".into())
        })?;
        mechanisms.push(EnforcedMechanism::SeccompBpfFilter);
        Some(build_seccomp_denylist_bpf(
            &spec.seccomp_denied_syscalls,
            arch,
            spec.max_seccomp_rules,
        )?)
    };

    let workspace = spec.mode == ContainmentMode::WorkspaceContained;
    let abi = if workspace {
        probe_landlock_abi()
    } else {
        None
    };
    if workspace && abi.is_none() {
        missing.push("Landlock unavailable on this kernel".into());
    }
    let entries = match abi {
        Some(_) => collect_landlock_c_paths(spec)?,
        None => Vec::new(),
    };
    if entries.is_empty() {
        if !spec.deny_paths.is_empty() {
            missing.push("deny paths need a Landlock ruleset".into());
        }
    } else {
        mechanisms.push(EnforcedMechanism::LandlockRuleset);
    }
    let coverage = compute_landlock_coverage(abi, spec.unshare_network, true);
    let enforce_net = matches!(
        coverage,
        LandlockCoverage::FsAndNetPort | LandlockCoverage::FsNetAndAbi6Scope
    );
    if enforce_net {
        mechanisms.push(EnforcedMechanism::LandlockNetPort);
    }
    let sockets_denied = spec.seccomp_denied_syscalls.iter().any(|s| s == "socket");
    if spec.unshare_network && !enforce_net && !sockets_denied {
        missing.push("network not fenced: no Landlock TCP rules and sockets allowed".into());
    }
    let enforce_scope = abi.is_some_and(|v| v >= 6);
    if enforce_scope && !entries.is_empty() {
        mechanisms.push(EnforcedMechanism::LandlockUnixScope);
    }
    install_linux_pre_exec(
        &mut command,
        privileges,
        abi,
        entries,
        Vec::new(),
        enforce_net,
        enforce_scope,
        seccomp,
        None,
        None,
    )?;
    Ok(PlatformOutcome {
        command,
        mechanisms,
        missing,
        keep: PlatformKeep::default(),
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn contain_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    use crate::macos::{build_macos_seatbelt_command, sbpl_denies_network};

    let built = build_macos_seatbelt_command(program, args, spec, env_pairs)?;
    let mut missing = Vec::new();
    if spec.mode != ContainmentMode::ObserveOnly {
        unix_unenforced(spec, &mut missing);
        let sbpl = spec.macos_seatbelt_sbpl.as_deref();
        if !built.mechanisms.contains(&EnforcedMechanism::MacOsSeatbelt) {
            missing.push("no Seatbelt profile for this worker".into());
        }
        if spec.unshare_network && !sbpl.is_some_and(sbpl_denies_network) {
            missing.push("network not fenced: the Seatbelt profile allows network access".into());
        }
        if !spec.deny_paths.is_empty() {
            missing.push("deny paths are not part of a pre-built Seatbelt profile".into());
        }
        // Under `deny default` root gains no operation the profile does not grant; under
        // `allow default` it keeps every privilege of root.
        if spec.privilege == PrivilegePolicy::DropAll
            && spec.mode != ContainmentMode::WorkspaceContained
            && crate::linux_sys::current_euid() == 0
        {
            missing.push("runs as root under an allow-default Seatbelt profile".into());
        }
    }
    Ok(PlatformOutcome {
        command: built.command,
        mechanisms: built.mechanisms,
        missing,
        keep: PlatformKeep {
            _profile_file: built.profile_file,
        },
    })
}

#[cfg(windows)]
pub(crate) fn contain_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    _env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    use std::os::windows::process::CommandExt;

    use grdr_sensor_windows::{JobObjectPlan, WinJobObjectHandle};
    use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

    let mut command = Command::new(program);
    command.args(args);
    if spec.mode == ContainmentMode::ObserveOnly {
        return Ok(PlatformOutcome {
            command,
            mechanisms: Vec::new(),
            missing: Vec::new(),
            keep: PlatformKeep::default(),
        });
    }
    // Anonymous: only this handle reaches the job, so no process can open it by name.
    let job = WinJobObjectHandle::from_plan(&JobObjectPlan {
        job_name: String::new(),
        kill_on_close: true,
        no_breakaway: true,
        active_process_limit: (spec.active_process_limit > 0).then_some(spec.active_process_limit),
        memory_limit_bytes: spec.memory_limit_bytes,
    })
    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    job.apply_ui_restrictions()
        .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    // The worker runs no instruction before it is in the job: it starts suspended and
    // `ContainedLaunch::attach` resumes it after the assignment.
    command.creation_flags(CREATE_SUSPENDED);
    let mut missing =
        vec!["worker runs without an AppContainer or restricted, low-integrity token".to_string()];
    if spec.unshare_network {
        missing.push("network not fenced for a spawned Windows worker".into());
    }
    if !spec.deny_paths.is_empty() || spec.mode == ContainmentMode::WorkspaceContained {
        missing.push("no filesystem ruleset for a spawned Windows worker".into());
    }
    if spec.privilege == PrivilegePolicy::DropAll {
        missing.push("privileges of the starting account are kept".into());
    }
    Ok(PlatformOutcome {
        command,
        mechanisms: vec![EnforcedMechanism::WindowsJobObject],
        missing,
        keep: PlatformKeep { job: Some(job) },
    })
}

#[cfg(windows)]
pub(crate) fn windows_mitigation_flags(level: WindowsChildMitigations) -> u64 {
    use windows_sys::Win32::System::WindowsProgramming::{
        PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE,
        PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE,
        PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
    };

    use crate::windows_sys_rt::{
        MITIGATION_EXTENSION_POINT_DISABLE, MITIGATION_IMAGE_LOAD_NO_LOW_LABEL,
        MITIGATION_IMAGE_LOAD_NO_REMOTE, MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32,
        MITIGATION_PROHIBIT_DYNAMIC_CODE, MITIGATION_WIN32K_SYSCALL_DISABLE,
    };

    let mut flags = u64::from(
        PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE
            | PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE
            | PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
    );
    if level == WindowsChildMitigations::Strict {
        flags |= MITIGATION_WIN32K_SYSCALL_DISABLE
            | MITIGATION_EXTENSION_POINT_DISABLE
            | MITIGATION_PROHIBIT_DYNAMIC_CODE
            | MITIGATION_IMAGE_LOAD_NO_REMOTE
            | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL
            | MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32;
    }
    flags
}

#[cfg(windows)]
pub(crate) fn windows_piped_missing(
    spec: &OsContainmentSpec,
    win_opts: WindowsChildLaunchOptions,
    restricted_token_applied: bool,
) -> Vec<String> {
    let mut missing = Vec::new();
    if !restricted_token_applied {
        missing.push("worker runs without restricted token or AppContainer".into());
    } else if win_opts.integrity == WindowsChildIntegrity::Medium {
        missing
            .push("worker runs at Medium integrity without Low integrity or AppContainer".into());
    } else if win_opts.integrity == WindowsChildIntegrity::Inherit {
        missing.push("worker inherits parent integrity level without Low integrity".into());
    }
    if spec.unshare_network && !win_opts.network_fenced_externally {
        missing.push("network not fenced for a spawned Windows worker".into());
    }
    if !spec.deny_paths.is_empty() || spec.mode == ContainmentMode::WorkspaceContained {
        missing.push("no AppContainer filesystem ruleset for a spawned Windows worker".into());
    }
    if spec.privilege == PrivilegePolicy::DropAll && !restricted_token_applied {
        missing.push("privileges of the starting account are kept".into());
    }
    missing
}

#[cfg(windows)]
pub(crate) struct WindowsPipedLaunch {
    pub(crate) process: crate::windows_spawn::WinContainedProcess,
    pub(crate) stdin: Option<std::fs::File>,
    pub(crate) stdout: Option<std::fs::File>,
    pub(crate) mechanisms: Vec<EnforcedMechanism>,
    pub(crate) missing: Vec<String>,
    pub(crate) keep: PlatformKeep,
}

#[cfg(windows)]
pub(crate) fn spawn_windows_piped_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    env_pairs: &[(String, String)],
    win_opts: WindowsChildLaunchOptions,
) -> Result<WindowsPipedLaunch, SandboxError> {
    let mitigation_flags = windows_mitigation_flags(win_opts.mitigations);
    let spawned = crate::windows_spawn::spawn_windows_contained_piped(
        program,
        args,
        spec,
        env_pairs,
        win_opts,
        mitigation_flags,
    )?;
    let missing = windows_piped_missing(spec, win_opts, spawned.restricted_token_applied);
    Ok(WindowsPipedLaunch {
        process: spawned.process,
        stdin: spawned.stdin,
        stdout: spawned.stdout,
        mechanisms: spawned.mechanisms,
        missing,
        keep: PlatformKeep {
            job: Some(spawned.job),
        },
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn contain_for_platform(
    _program: &str,
    _args: &[String],
    _spec: &OsContainmentSpec,
    _env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    Err(SandboxError::ContainmentSetup(
        "OS sandbox containment unsupported on target operating system".into(),
    ))
}
