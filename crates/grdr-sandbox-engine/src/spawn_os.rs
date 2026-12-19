// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! The per-OS step of [`crate::spawn::prepare_contained_spawn`]: the containment each OS attaches
//! to a worker command, and every field of the spec it could not enforce.

use std::process::Command;

use crate::SandboxError;
use crate::policy::{EnforcedMechanism, OsContainmentSpec};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::{ContainmentMode, policy::PrivilegePolicy};

/// The underlying launcher backend selected by [`contain_for_platform`].
pub(crate) enum SpawnBackend {
    Std(Command),
    #[cfg(windows)]
    Win32(Box<crate::windows_spawn::WinSpawnPlan>),
}

impl SpawnBackend {
    pub(crate) fn set_workdir(&mut self, dir: &std::path::Path) {
        match self {
            Self::Std(command) => {
                command.current_dir(dir);
            }
            #[cfg(windows)]
            Self::Win32(_) => {}
        }
    }

    pub(crate) fn set_filtered_env(&mut self, env_pairs: &[(String, String)]) {
        match self {
            Self::Std(command) => {
                command.env_clear();
                command.envs(env_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            }
            #[cfg(windows)]
            Self::Win32(_) => {}
        }
    }
}

/// What the platform step enforced, what it could not, and the OS objects the launch keeps.
pub(crate) struct PlatformOutcome {
    pub backend: SpawnBackend,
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
    pub win: crate::windows_spawn::WinSpawnKeep,
}

/// The spec fields no spawned worker gets on Linux or macOS: they need a cgroup or a launcher
/// that wraps the process, which only [`crate::execute_contained_command`] sets up.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_unenforced(spec: &OsContainmentSpec, missing: &mut Vec<String>) {
    if spec.memory_limit_bytes > 0 || spec.active_process_limit > 0 || spec.cgroup_dir.is_some() {
        missing.push("memory and process limits are not applied to a spawned worker".into());
    }
}

/// Why an AppContainer engine worker without a job process cap is reported as partial.
#[cfg(windows)]
pub(crate) const CHILD_PROCESS_UNLIMITED: &str =
    "an AppContainer engine worker may start any number of child processes";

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
            backend: SpawnBackend::Std(command),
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
        backend: SpawnBackend::Std(command),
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
        backend: SpawnBackend::Std(built.command),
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
    env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    use crate::ContainmentMode;
    use crate::policy::{PrivilegePolicy, WindowsTokenMode};
    use crate::windows_spawn::{WinSpawnKeep, WinSpawnPlan, uses_app_container};

    if spec.mode == ContainmentMode::ObserveOnly {
        let mut command = Command::new(program);
        command.args(args);
        return Ok(PlatformOutcome {
            backend: SpawnBackend::Std(command),
            mechanisms: Vec::new(),
            missing: Vec::new(),
            keep: PlatformKeep::default(),
        });
    }

    let use_ac = uses_app_container(spec);
    let mut mechanisms = vec![
        EnforcedMechanism::WindowsJobObject,
        EnforcedMechanism::WindowsMitigationPolicy,
    ];
    let mut missing = Vec::new();
    if use_ac || spec.windows_token == WindowsTokenMode::Restricted {
        mechanisms.push(EnforcedMechanism::WindowsRestrictedToken);
    } else {
        missing
            .push("worker runs without an AppContainer or restricted, low-integrity token".into());
        if spec.unshare_network {
            missing.push("network not fenced for a spawned Windows worker".into());
        }
        if !spec.deny_paths.is_empty() || spec.mode == ContainmentMode::WorkspaceContained {
            missing.push("no filesystem ruleset for a spawned Windows worker".into());
        }
        if spec.privilege == PrivilegePolicy::DropAll {
            missing.push("privileges of the starting account are kept".into());
        }
    }

    if use_ac
        && spec.active_process_limit == 0
        && crate::windows::is_strict_engine_child(program, spec)
    {
        missing.push(CHILD_PROCESS_UNLIMITED.into());
    }

    Ok(PlatformOutcome {
        backend: SpawnBackend::Win32(Box::new(WinSpawnPlan {
            program: program.to_owned(),
            args: args.to_vec(),
            spec: spec.clone(),
            env_pairs: env_pairs.to_vec(),
        })),
        mechanisms,
        missing,
        keep: PlatformKeep {
            win: WinSpawnKeep::default(),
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
