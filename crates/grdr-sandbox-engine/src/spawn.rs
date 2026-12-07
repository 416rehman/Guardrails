// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Long-lived workers (`grdr-engine`, wrapped MCP servers) that their caller supervises over
//! piped stdio. [`prepare_contained_spawn`] returns a [`Command`] that carries the kernel
//! containment each OS can attach to a process the caller starts itself, and a
//! [`ContainedLaunch`] the caller keeps for as long as the process runs.
//!
//! - Linux: `PR_SET_NO_NEW_PRIVS`, every capability dropped, the Landlock ruleset (workspace
//!   launches), and the seccomp denylist, installed in the child just before exec.
//! - macOS: the Seatbelt profile, entered by the system helper before it execs the program.
//! - Windows: an anonymous job object (kill on close, no breakaway, UI restrictions and the
//!   spec's limits). The process starts suspended and runs only once it is in the job.
//!
//! The report names every field of the spec the launch could not enforce, so a worker is never
//! reported contained beyond what the OS applied.

use std::process::{Child, Command};

use grdr_model::AssuranceLevel;

use crate::env_policy::build_filtered_env;
use crate::policy::{EnforcedMechanism, OsContainmentSpec};
use crate::spawn_os::{PlatformKeep, contain_for_platform};
use crate::{ContainmentMode, SandboxError, SandboxReport};

/// The health condition (docs/design/11 section 2) a worker launch with a missing element sets; its
/// detail is the report's partial reason.
pub const ENGINE_SANDBOX_PARTIAL: &str = "engine-sandbox-partial";

/// What a contained worker launch enforces, and the OS objects that must outlive the process.
#[derive(Debug)]
pub struct ContainedLaunch {
    pub sandbox_report: SandboxReport,
    pub enforced_mechanisms: Vec<EnforcedMechanism>,
    keep: PlatformKeep,
}

/// A worker command with containment attached, and the launch record that goes with it.
#[derive(Debug)]
pub struct ContainedCommand {
    pub command: Command,
    pub launch: ContainedLaunch,
}

impl ContainedLaunch {
    /// Finishes containment of the started `child`, which the caller still holds. On Windows the
    /// suspended process joins the job object by its handle, then runs. The caller stops the
    /// process when this fails.
    pub fn attach(&self, child: &Child) -> Result<(), SandboxError> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;

            if let Some(job) = &self.keep.job {
                job.assign_process_handle(child.as_raw_handle())
                    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
                grdr_sensor_windows::resume_suspended_process(child.id())
                    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (child, &self.keep);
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
            keep: outcome.keep,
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
        ContainmentMode::SanitizedEnv => {
            let mut reasons = vec!["syscall containment without a filesystem ruleset".to_string()];
            reasons.extend(missing.iter().cloned());
            (AssuranceLevel::Al2Guided, Some(reasons.join("; ")))
        }
        ContainmentMode::WorkspaceContained => {
            (AssuranceLevel::Al2Guided, Some(missing.join("; ")))
        }
    }
}

fn push_unique(mechanisms: &mut Vec<EnforcedMechanism>, mechanism: EnforcedMechanism) {
    if !mechanisms.contains(&mechanism) {
        mechanisms.push(mechanism);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{engine_worker_spec, mcp_server_spec};

    #[test]
    fn an_empty_program_or_missing_workdir_is_refused() {
        let spec = mcp_server_spec("sess", "agent", "npx", &[]).unwrap();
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
    fn every_unenforced_field_is_named_in_the_report() {
        let missing = vec!["limits".to_string(), "network".to_string()];
        let (level, reason) = summarize(ContainmentMode::WorkspaceContained, &missing);
        assert_eq!(level, AssuranceLevel::Al2Guided);
        assert_eq!(reason.as_deref(), Some("limits; network"));
        let (level, reason) = summarize(ContainmentMode::WorkspaceContained, &[]);
        assert_eq!((level, reason), (AssuranceLevel::Al3Contained, None));
        let (_, reason) = summarize(ContainmentMode::SanitizedEnv, &missing);
        assert!(reason.is_some_and(|r| r.contains("limits; network")));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn limits_a_spawned_worker_cannot_apply_lower_the_assurance() {
        let mut spec = engine_worker_spec(std::env::temp_dir(), Vec::new()).unwrap();
        spec.memory_limit_bytes = 1 << 30;
        let contained = prepare_contained_spawn("/bin/sh", &[], &spec, &[]).unwrap();
        let report = &contained.launch.sandbox_report;
        assert_eq!(report.effective_assurance, AssuranceLevel::Al2Guided);
        assert!(
            report
                .partial_reason
                .as_deref()
                .is_some_and(|r| r.contains("memory and process limits"))
        );
    }

    #[test]
    fn secrets_are_stripped_and_the_report_never_claims_more_than_it_enforced() {
        let spec = mcp_server_spec("sess-2", "agent", "npx", &[]).unwrap();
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
        for mechanism in [
            EnforcedMechanism::SeccompBpfFilter,
            EnforcedMechanism::CapabilitiesDropped,
        ] {
            assert!(contained.launch.enforced_mechanisms.contains(&mechanism));
        }
        #[cfg(target_os = "macos")]
        assert!(
            contained
                .launch
                .enforced_mechanisms
                .contains(&EnforcedMechanism::MacOsSeatbelt)
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_worker_runs_only_once_it_is_in_its_job() {
        let spec = engine_worker_spec(std::env::temp_dir(), Vec::new()).unwrap();
        let shell = std::env::var("ComSpec").unwrap();
        let env: Vec<(String, String)> = std::env::vars().collect();
        let mut contained =
            prepare_contained_spawn(&shell, &["/c".into(), "exit 7".into()], &spec, &env).unwrap();
        let report = &contained.launch.sandbox_report;
        assert_eq!(report.effective_assurance, AssuranceLevel::Al2Guided);
        assert!(
            report
                .partial_reason
                .as_deref()
                .is_some_and(|r| r.contains("AppContainer"))
        );
        let mut child = contained.command.spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            child.try_wait().unwrap().is_none(),
            "the worker waits suspended until it is in the job"
        );
        contained.launch.attach(&child).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }

    /// Runs `sh -c script` as a contained engine worker in `data_dir` and returns its exit code.
    #[cfg(target_os = "linux")]
    fn run_engine_worker(data_dir: &std::path::Path, script: &str) -> i32 {
        let spec = engine_worker_spec(data_dir.to_path_buf(), vec!["/usr/bin".into()]).unwrap();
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
        assert_eq!(
            run_engine_worker(
                &data,
                "exec grep -q '^CapEff:.0000000000000000' /proc/self/status"
            ),
            0,
            "the worker holds no capability"
        );
        assert_eq!(
            run_engine_worker(
                &data,
                "exec grep -q '^CapBnd:.0000000000000000' /proc/self/status"
            ) == 0,
            crate::linux_sys::current_euid() == 0,
            "the bounding set is cleared where the launcher may change it"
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
