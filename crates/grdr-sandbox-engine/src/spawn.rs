// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Long-lived workers (`grdr-engine`, wrapped MCP servers) that their caller supervises over
//! piped stdio. [`prepare_contained_spawn`] returns a [`Command`] that carries the kernel
//! containment each OS can attach to a process the caller starts itself, and a
//! [`ContainedLaunch`] the caller keeps for as long as the process runs.
//!
//! - Linux: `PR_SET_NO_NEW_PRIVS`, the Landlock ruleset (workspace launches), and the seccomp
//!   denylist, installed in the child just before exec.
//! - macOS: the Seatbelt profile, entered by the system helper before it execs the program.
//! - Windows: a job object (kill on close, no breakaway, UI restrictions and the spec's limits)
//!   the process joins as soon as it starts.

use std::process::Command;

use grdr_model::AssuranceLevel;

use crate::env_policy::build_filtered_env;
use crate::policy::{EnforcedMechanism, OsContainmentSpec};
use crate::{ContainmentMode, SandboxError, SandboxReport};

/// What a contained worker launch enforces, and the OS objects that must outlive the process.
#[derive(Debug)]
pub struct ContainedLaunch {
    pub sandbox_report: SandboxReport,
    pub enforced_mechanisms: Vec<EnforcedMechanism>,
    #[cfg(windows)]
    job: Option<grdr_sensor_windows::WinJobObjectHandle>,
}

/// A worker command with containment attached, and the launch record that goes with it.
#[derive(Debug)]
pub struct ContainedCommand {
    pub command: Command,
    pub launch: ContainedLaunch,
}

/// What the platform step enforced and what it could not.
struct PlatformOutcome {
    command: Command,
    mechanisms: Vec<EnforcedMechanism>,
    missing: Vec<String>,
    #[cfg(windows)]
    job: Option<grdr_sensor_windows::WinJobObjectHandle>,
}

impl ContainedLaunch {
    /// Finishes containment of the started process `pid`, which the caller still holds. On
    /// Windows the process joins the job object; the caller stops the process when this fails.
    pub fn attach(&self, pid: u32) -> Result<(), SandboxError> {
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                job.assign_process(pid)
                    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            Ok(())
        }
    }
}

/// Builds the command for a contained worker. Its environment is filtered by the spec and the
/// sensitive-variable policy, and it starts in the spec's working directory.
pub fn prepare_contained_spawn(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
) -> Result<ContainedCommand, SandboxError> {
    if program.trim().is_empty() || program.contains('\0') {
        return Err(SandboxError::EmptyProgram);
    }
    if let Some(dir) = &spec.workdir
        && !dir.is_dir()
    {
        return Err(SandboxError::InvalidWorkdir(dir.display().to_string()));
    }
    let (env_pairs, stripped_env_vars) = build_filtered_env(spec, inherited_env);
    let outcome = contain_for_platform(program, args, spec, &env_pairs)?;
    let mut command = outcome.command;
    let mut mechanisms = outcome.mechanisms;
    if let Some(dir) = &spec.workdir {
        command.current_dir(dir);
        push_unique(&mut mechanisms, EnforcedMechanism::WorkdirScoped);
    }
    command.env_clear();
    command.envs(env_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    push_unique(&mut mechanisms, EnforcedMechanism::EnvSanitized);

    let (effective_assurance, partial_reason) = summarize(spec.mode, &outcome.missing);
    Ok(ContainedCommand {
        command,
        launch: ContainedLaunch {
            sandbox_report: SandboxReport {
                mode: spec.mode,
                effective_assurance,
                stripped_env_vars,
                workdir: spec.workdir.as_ref().map(|d| d.display().to_string()),
                partial_reason,
            },
            enforced_mechanisms: mechanisms,
            #[cfg(windows)]
            job: outcome.job,
        },
    })
}

fn summarize(mode: ContainmentMode, missing: &[String]) -> (AssuranceLevel, Option<String>) {
    match mode {
        ContainmentMode::ObserveOnly => (
            AssuranceLevel::Al1Observed,
            Some("observe-only launch without containment".into()),
        ),
        ContainmentMode::WorkspaceContained if missing.is_empty() => {
            (AssuranceLevel::Al3Contained, None)
        }
        ContainmentMode::SanitizedEnv if missing.is_empty() => (
            AssuranceLevel::Al2Guided,
            Some("syscall containment without a filesystem ruleset".into()),
        ),
        ContainmentMode::SanitizedEnv | ContainmentMode::WorkspaceContained => {
            (AssuranceLevel::Al2Guided, Some(missing.join("; ")))
        }
    }
}

fn push_unique(mechanisms: &mut Vec<EnforcedMechanism>, mechanism: EnforcedMechanism) {
    if !mechanisms.contains(&mechanism) {
        mechanisms.push(mechanism);
    }
}

#[cfg(target_os = "linux")]
fn contain_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    _env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    use crate::linux_landlock::{
        LandlockCoverage, collect_landlock_c_paths, compute_landlock_coverage, probe_landlock_abi,
    };
    use crate::linux_seccomp::{SeccompTargetArch, build_seccomp_denylist_bpf};
    use crate::linux_sys::install_linux_pre_exec;

    let mut command = Command::new(program);
    command.args(args);
    let mut mechanisms = Vec::new();
    let mut missing = Vec::new();
    if spec.mode == ContainmentMode::ObserveOnly {
        return Ok(PlatformOutcome {
            command,
            mechanisms,
            missing,
        });
    }
    mechanisms.push(EnforcedMechanism::NoNewPrivs);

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
    let coverage = compute_landlock_coverage(abi, spec.unshare_network, true);
    if !entries.is_empty() {
        mechanisms.push(EnforcedMechanism::LandlockRuleset);
    }
    let enforce_net = matches!(
        coverage,
        LandlockCoverage::FsAndNetPort | LandlockCoverage::FsNetAndAbi6Scope
    );
    if enforce_net {
        mechanisms.push(EnforcedMechanism::LandlockNetPort);
    } else if workspace && spec.unshare_network && abi.is_some() {
        missing.push("TCP fence needs Landlock ABI 4".into());
    }
    let enforce_scope = abi.is_some_and(|v| v >= 6);
    if enforce_scope && !entries.is_empty() {
        mechanisms.push(EnforcedMechanism::LandlockUnixScope);
    }
    install_linux_pre_exec(
        &mut command,
        true,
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
    })
}

#[cfg(target_os = "macos")]
fn contain_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    let (command, mechanisms, _) =
        crate::macos::build_macos_seatbelt_command(program, args, spec, env_pairs)?;
    let mut missing = Vec::new();
    if spec.mode != ContainmentMode::ObserveOnly
        && !mechanisms.contains(&EnforcedMechanism::MacOsSeatbelt)
    {
        missing.push("no Seatbelt profile for this worker".into());
    }
    Ok(PlatformOutcome {
        command,
        mechanisms,
        missing,
    })
}

#[cfg(windows)]
fn contain_for_platform(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    _env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    use std::sync::atomic::{AtomicU64, Ordering};

    use grdr_sensor_windows::{JobObjectPlan, WinJobObjectHandle};

    static WORKER_JOB_SEQ: AtomicU64 = AtomicU64::new(0);

    let mut command = Command::new(program);
    command.args(args);
    if spec.mode == ContainmentMode::ObserveOnly {
        return Ok(PlatformOutcome {
            command,
            mechanisms: Vec::new(),
            missing: Vec::new(),
            job: None,
        });
    }
    let seq = WORKER_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job = WinJobObjectHandle::from_plan(&JobObjectPlan {
        job_name: format!("grdr-worker-{}-{seq}", std::process::id()),
        kill_on_close: true,
        no_breakaway: true,
        active_process_limit: (spec.active_process_limit > 0).then_some(spec.active_process_limit),
        memory_limit_bytes: spec.memory_limit_bytes,
    })
    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    job.apply_ui_restrictions()
        .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    Ok(PlatformOutcome {
        command,
        mechanisms: vec![EnforcedMechanism::WindowsJobObject],
        missing: vec!["worker runs without an AppContainer or low-integrity token".into()],
        job: Some(job),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn contain_for_platform(
    _program: &str,
    _args: &[String],
    _spec: &OsContainmentSpec,
    _env_pairs: &[(String, String)],
) -> Result<PlatformOutcome, SandboxError> {
    Err(SandboxError::ContainmentSetup(
        "OS sandbox containment unsupported on target operating system".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{engine_worker_spec, mcp_server_spec};

    #[test]
    fn an_empty_program_or_missing_workdir_is_refused() {
        let spec = mcp_server_spec("sess", "agent").unwrap();
        assert!(matches!(
            prepare_contained_spawn(" ", &[], &spec, &[]),
            Err(SandboxError::EmptyProgram)
        ));
        let missing = engine_worker_spec(
            std::env::temp_dir().join("grdr-no-such-dir-669"),
            Vec::new(),
        )
        .unwrap();
        assert!(matches!(
            prepare_contained_spawn("worker", &[], &missing, &[]),
            Err(SandboxError::InvalidWorkdir(_))
        ));
    }

    #[test]
    fn secrets_are_stripped_and_the_report_never_claims_more_than_it_enforced() {
        let spec = mcp_server_spec("sess-2", "agent").unwrap();
        let env = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("GITHUB_TOKEN".to_string(), "ghp_x".to_string()),
        ];
        let contained = prepare_contained_spawn("worker", &[], &spec, &env).unwrap();
        let report = &contained.launch.sandbox_report;
        assert_eq!(report.stripped_env_vars, vec!["GITHUB_TOKEN".to_string()]);
        assert_eq!(report.effective_assurance, AssuranceLevel::Al2Guided);
        assert!(report.partial_reason.is_some());
        let envs: Vec<String> = contained
            .command
            .get_envs()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(!envs.iter().any(|k| k == "GITHUB_TOKEN"));
        assert!(envs.iter().any(|k| k == "GRDR_CONTAINED"));
        #[cfg(target_os = "linux")]
        assert!(
            contained
                .launch
                .enforced_mechanisms
                .contains(&EnforcedMechanism::SeccompBpfFilter)
        );
    }

    /// Runs `sh -c script` as a contained engine worker in `data_dir` and returns its exit code.
    #[cfg(target_os = "linux")]
    fn run_engine_worker(data_dir: &std::path::Path, script: &str) -> i32 {
        let spec = engine_worker_spec(data_dir.to_path_buf(), Vec::new()).unwrap();
        let env = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
        let mut contained =
            prepare_contained_spawn("/bin/sh", &["-c".into(), script.into()], &spec, &env).unwrap();
        let status = contained.command.status().unwrap();
        status.code().unwrap_or(-1)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_linux_engine_worker_reads_only_its_own_proc_entry_and_data_dir() {
        let data = std::env::temp_dir().join(format!("grdr-spawn-669-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        assert_eq!(
            run_engine_worker(&data, "exec grep -q '^Seccomp:.2' /proc/self/status"),
            0
        );
        assert_eq!(run_engine_worker(&data, "echo ok > ./written"), 0);
        if crate::linux_landlock::probe_landlock_abi().is_some() {
            let parent = std::process::id();
            assert_ne!(
                run_engine_worker(&data, &format!("cat /proc/{parent}/environ")),
                0,
                "another process's environ must stay unreadable"
            );
            assert_ne!(run_engine_worker(&data, "ls /proc/1/"), 0);
            assert_ne!(run_engine_worker(&data, "echo x > /tmp/grdr-669-escape"), 0);
        }
        let _ = std::fs::remove_dir_all(&data);
    }
}
