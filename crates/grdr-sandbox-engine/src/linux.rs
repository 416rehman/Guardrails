// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use grdr_model::AssuranceLevel;

use crate::SandboxError;
#[cfg(target_os = "linux")]
use crate::env_policy::{build_filtered_env, parse_proxy_port_from_env};
pub use crate::linux_bwrap::{
    CgroupStopOutcome, CgroupV2Plan, attach_pid_to_cgroup_v2, build_cgroup_plan,
    prepare_cgroup_v2_dir, stop_cgroup_v2_subtree, validate_cgroup_v2_dir_in,
};
#[cfg(target_os = "linux")]
pub use crate::linux_bwrap::{build_bwrap_args, build_systemd_scope_args, find_safe_executable};
#[cfg(target_os = "linux")]
use crate::linux_landlock::{
    LandlockCoverage, collect_landlock_c_paths, compute_landlock_coverage, probe_landlock_abi,
};
#[cfg(target_os = "linux")]
use crate::linux_net_bridge::LinuxUnixProxyBridge;
#[cfg(target_os = "linux")]
use crate::linux_notify::NotifyInstall;
pub use crate::linux_seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, BPF_JMP_JEQ_K, BPF_LD_W_ABS, BPF_RET_K, BpfFilterInsn,
    SECCOMP_RET_ALLOW_VAL, SECCOMP_RET_ERRNO_ENOSYS, SECCOMP_RET_ERRNO_EPERM,
    SECCOMP_RET_KILL_PROCESS_VAL, SeccompTargetArch, build_seccomp_denylist_bpf,
    build_seccomp_notify_filter, lookup_seccomp_syscall_nr,
};
#[cfg(target_os = "linux")]
use crate::linux_sys::{ChildPrivilegeStep, create_bwrap_seccomp_pipe, install_linux_pre_exec};
pub use crate::linux_sys::{open_nofollow_nonblock_ro, path_writable_os};
#[cfg(target_os = "linux")]
use crate::policy::{
    CgroupScopePolicy, EnforcedMechanism, LandlockScopePolicy, LinuxNamespaceMode,
    NetworkFencePolicy, PrivilegePolicy,
};
use crate::policy::{LinuxExecutionOptions, OsContainmentSpec, SandboxExecutionReport};
#[cfg(target_os = "linux")]
use crate::{ContainmentMode, SandboxReport};

#[cfg(target_os = "linux")]
const NOTIFY_SKIPPED_REASON: &str = "seccomp notify skipped: the systemd scope wrapper would be filtered before it launches the tree, so connect and sendto are not brokered";

/// The Landlock rule for `/proc/self` is built before exec, so it names the launched process's
/// own entry only.
#[cfg(target_os = "linux")]
const DIRECT_PROC_SELF_WARNING: &str = "direct Landlock launch: processes the agent starts cannot read their own /proc entries; install bubblewrap for a private /proc";

#[cfg(target_os = "linux")]
struct PreparedNetworkSetup {
    use_bwrap: bool,
    landlock_abi: Option<u32>,
    can_landlock_net: bool,
    bwrap_bin: Option<std::path::PathBuf>,
}

#[cfg(unix)]
pub fn current_euid() -> u32 {
    crate::linux_sys::current_euid()
}

#[cfg(target_os = "linux")]
pub fn execute_linux(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, SandboxError> {
    execute_linux_with_options(
        program,
        args,
        spec,
        inherited_env,
        &LinuxExecutionOptions::default(),
    )
}

/// The notify filter of a launch that owns a listener, or none when the launch has no listener or
/// runs without containment.
#[cfg(target_os = "linux")]
fn notify_install_for(
    spec: &OsContainmentSpec,
    options: &LinuxExecutionOptions,
) -> Result<Option<NotifyInstall>, SandboxError> {
    let Some(request) = &options.seccomp_notify else {
        return Ok(None);
    };
    if spec.mode == ContainmentMode::ObserveOnly {
        return Ok(None);
    }
    let arch = SeccompTargetArch::current().ok_or_else(|| {
        SandboxError::ContainmentSetup("seccomp BPF unsupported on target CPU architecture".into())
    })?;
    Ok(Some(NotifyInstall {
        insns: build_seccomp_notify_filter(&request.syscalls, arch, spec.max_seccomp_rules)?,
        socket_fd: request.socket_fd,
    }))
}

#[cfg(target_os = "linux")]
pub fn execute_linux_with_options(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
    options: &LinuxExecutionOptions,
) -> Result<SandboxExecutionReport, SandboxError> {
    let (mut env_pairs, stripped_env_vars) = build_filtered_env(spec, inherited_env);
    let mut mechanisms = vec![EnforcedMechanism::EnvSanitized];
    let mut warnings = Vec::new();
    let mut allowed_tcp_ports = options.allowed_tcp_ports.clone();
    if let Some(port) = parse_proxy_port_from_env(&spec.extra_env)
        && !allowed_tcp_ports.contains(&port)
    {
        allowed_tcp_ports.push(port);
    }

    let seccomp_insns =
        if spec.mode != ContainmentMode::ObserveOnly && !spec.seccomp_denied_syscalls.is_empty() {
            let arch = SeccompTargetArch::current().ok_or_else(|| {
                SandboxError::ContainmentSetup(
                    "seccomp BPF unsupported on target CPU architecture".into(),
                )
            })?;
            Some(build_seccomp_denylist_bpf(
                &spec.seccomp_denied_syscalls,
                arch,
                spec.max_seccomp_rules,
            )?)
        } else {
            None
        };

    let net_fence_needed = spec.unshare_network && spec.mode == ContainmentMode::WorkspaceContained;
    let net_setup = resolve_network_setup(spec, options, net_fence_needed, &mut warnings)?;
    let mut notify_install = notify_install_for(spec, options)?;

    let cgroup_plan = build_cgroup_plan(spec);
    let mut direct_cgroup_ok = false;
    if let Some(plan) = &cgroup_plan {
        match prepare_cgroup_v2_dir(plan, Path::new("/sys/fs/cgroup")) {
            Ok(()) => {
                mechanisms.push(EnforcedMechanism::CgroupV2Limits);
                direct_cgroup_ok = true;
            }
            Err(err) if options.cgroup_scope == CgroupScopePolicy::AllowSystemdTransient => {
                warnings.push(format!("direct cgroup v2 skipped: {err}"));
            }
            Err(err) => return Err(err),
        }
    }

    let mut seccomp_pipe_guard = None;
    let mut proxy_bridge: Option<LinuxUnixProxyBridge> = None;
    let (launch_prog, launch_args, bwrap_seccomp_fd) = if net_setup.use_bwrap {
        let pipe_fd = if let Some(insns) = &seccomp_insns {
            let (guard, fd) = create_bwrap_seccomp_pipe(insns)?;
            seccomp_pipe_guard = Some(guard);
            mechanisms.push(EnforcedMechanism::SeccompBpfFilter);
            Some(fd)
        } else {
            None
        };
        let mut bwrap_args = build_bwrap_args(program, args, spec, pipe_fd, true)?;
        if net_fence_needed && let Some(&proxy_port) = allowed_tcp_ports.first() {
            match LinuxUnixProxyBridge::start(proxy_port) {
                Ok(bridge) => {
                    let dir_str = bridge.socket_dir().to_string_lossy().into_owned();
                    let sock_str = bridge.socket_path().to_string_lossy().into_owned();
                    inject_bwrap_bind(&mut bwrap_args, &dir_str);
                    env_pairs.push(("GRDR_PROXY_UNIX_SOCKET".into(), sock_str));
                    mechanisms.push(EnforcedMechanism::UnixProxyBridge);
                    proxy_bridge = Some(bridge);
                }
                Err(err) if options.network_fence == NetworkFencePolicy::Strict => return Err(err),
                Err(err) => warnings.push(format!("unix proxy bridge skipped: {err}")),
            }
        }
        mechanisms.push(EnforcedMechanism::BubblewrapNamespace);
        let bwrap_str = net_setup
            .bwrap_bin
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "bwrap".into());
        (bwrap_str, bwrap_args, pipe_fd)
    } else {
        if net_fence_needed && !net_setup.can_landlock_net {
            if options.network_fence == NetworkFencePolicy::Strict {
                return Err(SandboxError::ContainmentSetup(
                    "strict network fence unavailable without bwrap or Landlock ABI >= 4".into(),
                ));
            }
            warnings.push(
                "Direct Landlock+seccomp mode enforces FS/syscall containment without CLONE_NEWNET network isolation"
                    .into(),
            );
        }
        (program.to_string(), args.to_vec(), None)
    };
    if net_fence_needed
        && !net_setup.use_bwrap
        && options.network_fence == NetworkFencePolicy::Strict
    {
        return Err(SandboxError::ContainmentSetup(
            "strict network fence requires bwrap CLONE_NEWNET isolation (Direct mode cannot isolate UDP or loopback)".into(),
        ));
    }

    let (final_prog, final_args, used_systemd_scope) = maybe_wrap_systemd_scope(
        spec,
        options,
        direct_cgroup_ok,
        net_setup.use_bwrap,
        launch_prog,
        launch_args,
        &mut mechanisms,
    );

    let notify_skipped = used_systemd_scope && notify_install.take().is_some();
    if notify_skipped {
        if options.network_fence == NetworkFencePolicy::Strict {
            return Err(SandboxError::ContainmentSetup(
                "strict network fence refuses dropping seccomp notify under systemd-run scope"
                    .into(),
            ));
        }
        warnings.push(NOTIFY_SKIPPED_REASON.into());
    }
    if notify_install.is_some() {
        mechanisms.push(EnforcedMechanism::SeccompUnotifyBroker);
    }
    let mut cmd = std::process::Command::new(final_prog);
    cmd.args(final_args);
    if let Some(dir) = &spec.workdir {
        cmd.current_dir(dir);
        mechanisms.push(EnforcedMechanism::WorkdirScoped);
    }
    cmd.env_clear();
    for (k, v) in &env_pairs {
        cmd.env(k, v);
    }

    let enforce_no_new_privs = spec.mode != ContainmentMode::ObserveOnly
        || matches!(spec.privilege, PrivilegePolicy::DropAll);
    if enforce_no_new_privs {
        mechanisms.push(EnforcedMechanism::NoNewPrivs);
    }

    let enforce_scope = options.landlock_scope == LandlockScopePolicy::FullAbi6Scope;
    if !net_setup.use_bwrap {
        let landlock_entries = collect_landlock_c_paths(spec)?;
        let coverage =
            compute_landlock_coverage(net_setup.landlock_abi, net_fence_needed, enforce_scope);
        if net_setup.landlock_abi.is_some() && !landlock_entries.is_empty() {
            mechanisms.push(EnforcedMechanism::LandlockRuleset);
            if matches!(
                coverage,
                LandlockCoverage::FsAndNetPort | LandlockCoverage::FsNetAndAbi6Scope
            ) {
                mechanisms.push(EnforcedMechanism::LandlockNetPort);
            }
            if coverage == LandlockCoverage::FsNetAndAbi6Scope {
                mechanisms.push(EnforcedMechanism::LandlockUnixScope);
            }
            warnings.push(DIRECT_PROC_SELF_WARNING.into());
        } else if spec.mode == ContainmentMode::WorkspaceContained {
            warnings.push("Landlock ABI unavailable; skipping Landlock ruleset".into());
        }
        if seccomp_insns.is_some() {
            mechanisms.push(EnforcedMechanism::SeccompBpfFilter);
        }
        install_linux_pre_exec(
            &mut cmd,
            ChildPrivilegeStep::no_new_privs(enforce_no_new_privs),
            net_setup.landlock_abi,
            landlock_entries,
            allowed_tcp_ports,
            net_fence_needed,
            enforce_scope,
            seccomp_insns,
            None,
            notify_install,
        )?;
    } else if (!used_systemd_scope && enforce_no_new_privs)
        || bwrap_seccomp_fd.is_some()
        || notify_install.is_some()
    {
        install_linux_pre_exec(
            &mut cmd,
            ChildPrivilegeStep::no_new_privs(enforce_no_new_privs && !used_systemd_scope),
            None,
            Vec::new(),
            Vec::new(),
            false,
            false,
            None,
            bwrap_seccomp_fd,
            notify_install,
        )?;
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| SandboxError::ProcessLaunch(err.to_string()))?;
    drop(seccomp_pipe_guard);
    if let Some(plan) = &cgroup_plan
        && mechanisms.contains(&EnforcedMechanism::CgroupV2Limits)
        && let Err(err) = attach_pid_to_cgroup_v2(&plan.dir, child.id())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    let status = child
        .wait()
        .map_err(|err| SandboxError::ProcessLaunch(err.to_string()))?;
    drop(proxy_bridge);
    let (mut effective_assurance, mut partial_reason) =
        summarize_linux_assurance(spec, &mechanisms);
    if notify_skipped {
        effective_assurance = effective_assurance.min(AssuranceLevel::Al2Guided);
        partial_reason = Some(match partial_reason {
            Some(reason) => format!("{reason}; {NOTIFY_SKIPPED_REASON}"),
            None => NOTIFY_SKIPPED_REASON.to_string(),
        });
    }

    Ok(SandboxExecutionReport {
        exit_code: status.code().unwrap_or(1),
        success: status.success(),
        sandbox_report: SandboxReport {
            mode: spec.mode,
            effective_assurance,
            stripped_env_vars,
            workdir: spec.workdir.as_ref().map(|d| d.display().to_string()),
            partial_reason,
        },
        enforced_mechanisms: mechanisms,
        warnings,
    })
}

#[cfg(target_os = "linux")]
fn resolve_network_setup(
    spec: &OsContainmentSpec,
    options: &LinuxExecutionOptions,
    net_fence_needed: bool,
    warnings: &mut Vec<String>,
) -> Result<PreparedNetworkSetup, SandboxError> {
    let bwrap_bin = find_safe_executable(&["bwrap"]);
    let wants_bwrap = spec.linux_namespace == LinuxNamespaceMode::Bubblewrap
        && spec.mode == ContainmentMode::WorkspaceContained;
    let use_bwrap = wants_bwrap && bwrap_bin.is_some();
    let landlock_abi = (spec.mode == ContainmentMode::WorkspaceContained)
        .then(probe_landlock_abi)
        .flatten();
    let can_landlock_net = net_fence_needed && landlock_abi.is_some_and(|v| v >= 4);

    if wants_bwrap && !use_bwrap {
        if options.network_fence == NetworkFencePolicy::Strict {
            return Err(SandboxError::ContainmentSetup(
                "strict bubblewrap containment requires `bwrap`; refusing silent Direct downgrade"
                    .into(),
            ));
        }
        warnings.push("bubblewrap `bwrap` missing; enforcing direct Landlock+seccomp".into());
    }
    Ok(PreparedNetworkSetup {
        use_bwrap,
        landlock_abi,
        can_landlock_net,
        bwrap_bin,
    })
}

#[cfg(target_os = "linux")]
fn inject_bwrap_bind(bwrap_args: &mut Vec<String>, dir: &str) {
    if let Some(pos) = bwrap_args.iter().position(|arg| arg == "--") {
        bwrap_args.splice(
            pos..pos,
            ["--ro-bind".into(), dir.to_string(), dir.to_string()],
        );
    }
}

#[cfg(target_os = "linux")]
fn maybe_wrap_systemd_scope(
    spec: &OsContainmentSpec,
    options: &LinuxExecutionOptions,
    direct_cgroup_ok: bool,
    use_bwrap: bool,
    launch_prog: String,
    launch_args: Vec<String>,
    mechanisms: &mut Vec<EnforcedMechanism>,
) -> (String, Vec<String>, bool) {
    if direct_cgroup_ok
        || !use_bwrap
        || spec.mode != ContainmentMode::WorkspaceContained
        || options.cgroup_scope != CgroupScopePolicy::AllowSystemdTransient
        || (spec.memory_limit_bytes == 0 && spec.active_process_limit == 0)
    {
        return (launch_prog, launch_args, false);
    }
    if let Some(sd_bin) = find_safe_executable(&["systemd-run"]) {
        let mut probe = std::process::Command::new(&sd_bin);
        probe.args(["--user", "--scope", "--quiet", "--", "true"]);
        if probe.output().is_ok_and(|o| o.status.success()) {
            mechanisms.push(EnforcedMechanism::SystemdTransientScope);
            let args = build_systemd_scope_args(
                &spec.session_id,
                spec.memory_limit_bytes,
                spec.active_process_limit,
                &launch_prog,
                &launch_args,
                true,
            );
            return (sd_bin.to_string_lossy().into_owned(), args, true);
        }
    }
    (launch_prog, launch_args, false)
}

#[cfg(target_os = "linux")]
fn summarize_linux_assurance(
    spec: &OsContainmentSpec,
    mechanisms: &[EnforcedMechanism],
) -> (AssuranceLevel, Option<String>) {
    if spec.mode == ContainmentMode::ObserveOnly {
        return (
            AssuranceLevel::Al1Observed,
            Some("observe-only launch without containment".into()),
        );
    }
    let has_fs = mechanisms.contains(&EnforcedMechanism::LandlockRuleset)
        || mechanisms.contains(&EnforcedMechanism::BubblewrapNamespace);
    let has_seccomp = mechanisms.contains(&EnforcedMechanism::SeccompBpfFilter);
    let has_full_net =
        !spec.unshare_network || mechanisms.contains(&EnforcedMechanism::BubblewrapNamespace);
    if spec.mode == ContainmentMode::WorkspaceContained && has_fs && has_seccomp && has_full_net {
        (AssuranceLevel::Al3Contained, None)
    } else if spec.mode == ContainmentMode::WorkspaceContained
        && has_fs
        && has_seccomp
        && mechanisms.contains(&EnforcedMechanism::LandlockNetPort)
    {
        (
            AssuranceLevel::Al2Guided,
            Some(
                "Direct Landlock ABI 4+ filters TCP ports without CLONE_NEWNET or UDP isolation"
                    .into(),
            ),
        )
    } else if spec.mode == ContainmentMode::WorkspaceContained && has_fs && has_seccomp {
        (
            AssuranceLevel::Al2Guided,
            Some("direct Landlock+seccomp without CLONE_NEWNET or Landlock net isolation".into()),
        )
    } else {
        (
            AssuranceLevel::Al2Guided,
            Some("linux launch without full Landlock/namespace + seccomp boundary".into()),
        )
    }
}

#[cfg(not(target_os = "linux"))]
pub fn execute_linux(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, SandboxError> {
    execute_linux_with_options(
        program,
        args,
        spec,
        inherited_env,
        &LinuxExecutionOptions::default(),
    )
}

#[cfg(not(target_os = "linux"))]
pub fn execute_linux_with_options(
    _program: &str,
    _args: &[String],
    _spec: &OsContainmentSpec,
    _inherited_env: &[(String, String)],
    _options: &LinuxExecutionOptions,
) -> Result<SandboxExecutionReport, SandboxError> {
    let _ = build_cgroup_plan;
    Err(SandboxError::ContainmentSetup(
        "Linux containment execution attempted on non-Linux host".into(),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::ContainmentMode;
    use crate::linux_bwrap::{build_bwrap_args, build_systemd_scope_args};
    use crate::policy::{LinuxNamespaceMode, PrivilegePolicy, WindowsTokenMode};

    fn test_spec(workdir: PathBuf, deny_paths: Vec<PathBuf>) -> OsContainmentSpec {
        OsContainmentSpec {
            session_id: "sess-lin".into(),
            agent_name: "agent".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: Some(workdir),
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths,
            extra_allow_env: Vec::new(),
            strip_secret_env: true,
            extra_env: Vec::new(),
            memory_limit_bytes: 512 * 1024 * 1024,
            active_process_limit: 16,
            privilege: PrivilegePolicy::DropAll,
            linux_namespace: LinuxNamespaceMode::Bubblewrap,
            cgroup_dir: None,
            seccomp_denied_syscalls: vec!["ptrace".into()],
            max_seccomp_rules: 64,
            unshare_network: true,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: None,
            windows_token: WindowsTokenMode::Restricted,
        }
    }

    #[test]
    fn builds_bwrap_and_systemd_scope_args_cleanly() {
        let wd = PathBuf::from("/workspace/demo");
        let mut spec = test_spec(wd.clone(), vec![wd.join(".env")]);
        spec.writable_paths.push(wd.clone());
        let args =
            build_bwrap_args("sh", &["-c".into(), "id".into()], &spec, Some(7), false).unwrap();
        assert!(args.iter().any(|a| a == "--unshare-net"));
        assert!(args.windows(2).any(|w| w == ["--seccomp", "7"]));

        let sd = build_systemd_scope_args("sess/42", 1_048_576, 64, "sh", &["-c".into()], true);
        assert!(sd.contains(&"--user".to_string()));
        assert!(sd.contains(&"--scope".to_string()));
        assert!(sd.contains(&"-pMemoryMax=1048576".to_string()));
        assert!(sd.contains(&"-pTasksMax=64".to_string()));
    }

    #[test]
    fn validates_and_writes_cgroup_v2_limits_under_allowed_root() {
        let raw_root = std::env::temp_dir().join(format!("grdr-cg-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&raw_root);
        fs::create_dir_all(&raw_root).unwrap();
        let root = fs::canonicalize(&raw_root).unwrap();
        let cg_dir = root.join("sess-1");
        let plan = CgroupV2Plan {
            dir: cg_dir.clone(),
            memory_max_bytes: Some(536_870_912),
            pids_max: Some(64),
        };
        prepare_cgroup_v2_dir(&plan, &root).unwrap();
        attach_pid_to_cgroup_v2(&cg_dir, 4242).unwrap();

        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.max")).unwrap(),
            "536870912\n"
        );
        assert_eq!(fs::read_to_string(cg_dir.join("pids.max")).unwrap(), "64\n");
        assert_eq!(
            fs::read_to_string(cg_dir.join("cgroup.procs")).unwrap(),
            "4242\n"
        );

        let escape_plan = CgroupV2Plan {
            dir: root.join("../escape"),
            memory_max_bytes: None,
            pids_max: None,
        };
        assert!(matches!(
            prepare_cgroup_v2_dir(&escape_plan, &root),
            Err(SandboxError::InvalidPolicy(_))
        ));
        let _ = fs::remove_dir_all(&raw_root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_network_fence_rejects_silent_downgrade_and_injects_proxy_bridge_bind() {
        let wd = PathBuf::from("/workspace/demo");
        let spec = test_spec(wd, Vec::new());
        let opts = LinuxExecutionOptions {
            network_fence: NetworkFencePolicy::Strict,
            ..LinuxExecutionOptions::default()
        };
        if find_safe_executable(&["bwrap"]).is_none() {
            assert!(matches!(
                resolve_network_setup(&spec, &opts, true, &mut Vec::new()),
                Err(SandboxError::ContainmentSetup(_))
            ));
        }

        let mut args = vec!["--unshare-net".into(), "--".into(), "sh".into()];
        inject_bwrap_bind(&mut args, "/run/user/1000/grdr-bridge");
        assert_eq!(
            args,
            vec![
                "--unshare-net",
                "--ro-bind",
                "/run/user/1000/grdr-bridge",
                "/run/user/1000/grdr-bridge",
                "--",
                "sh",
            ]
        );
    }
}
