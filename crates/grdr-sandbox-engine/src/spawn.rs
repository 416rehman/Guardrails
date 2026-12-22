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

use std::fs::File;
use std::io;
use std::process::{Child, Command, ExitStatus};

use grdr_model::AssuranceLevel;

use crate::env_policy::build_filtered_env;
use crate::policy::{EnforcedMechanism, OsContainmentSpec};
pub use crate::spawn_os::WindowsChildLaunchOptions;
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

#[derive(Debug)]
enum ContainedProcessInner {
    Std(Child),
    #[cfg(windows)]
    Win32(crate::windows_spawn::WinContainedProcess),
}

/// A live contained worker process with piped stdin/stdout and its lifetime-bound OS containment.
#[derive(Debug)]
pub struct ContainedProcess {
    pub pid: u32,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub launch: ContainedLaunch,
    inner: ContainedProcessInner,
}

impl ContainedProcess {
    /// Wraps an already spawned `std::process::Child` without extra OS containment handles.
    #[must_use]
    pub fn from_std_child(child: Child) -> Self {
        let pid = child.id();
        Self {
            pid,
            stdin: None,
            stdout: None,
            launch: ContainedLaunch {
                sandbox_report: SandboxReport {
                    mode: ContainmentMode::ObserveOnly,
                    effective_assurance: AssuranceLevel::Al1Observed,
                    stripped_env_vars: Vec::new(),
                    workdir: None,
                    partial_reason: None,
                },
                enforced_mechanisms: Vec::new(),
                keep: PlatformKeep::default(),
            },
            inner: ContainedProcessInner::Std(child),
        }
    }

    #[must_use]
    pub const fn as_std_child_mut(&mut self) -> Option<&mut Child> {
        match &mut self.inner {
            ContainedProcessInner::Std(child) => Some(child),
            #[cfg(windows)]
            ContainedProcessInner::Win32(_) => None,
        }
    }

    #[must_use]
    pub const fn id(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.inner {
            ContainedProcessInner::Std(child) => child.try_wait(),
            #[cfg(windows)]
            ContainedProcessInner::Win32(proc_handle) => proc_handle.try_wait(),
        }
    }

    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.inner {
            ContainedProcessInner::Std(child) => child.kill(),
            #[cfg(windows)]
            ContainedProcessInner::Win32(proc_handle) => proc_handle.kill(),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.inner {
            ContainedProcessInner::Std(child) => child.wait(),
            #[cfg(windows)]
            ContainedProcessInner::Win32(proc_handle) => proc_handle.wait(),
        }
    }

    #[cfg(windows)]
    #[must_use]
    pub fn process_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        use std::os::windows::io::AsHandle as _;
        match &self.inner {
            ContainedProcessInner::Std(child) => child.as_handle(),
            ContainedProcessInner::Win32(proc_handle) => proc_handle.process_handle(),
        }
    }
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

/// Starts a long-lived worker with piped stdin/stdout and full OS containment. On Windows this
/// spawns through `CreateProcessAsUserW` + `STARTUPINFOEXW` so the child receives a restricted
/// token, lowered integrity level, mitigation policies, optional child-process block, explicit
/// stdio-only handle list, and an anonymous Job Object before its first instruction executes.
pub fn spawn_contained_piped(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
    win_opts: WindowsChildLaunchOptions,
) -> Result<ContainedProcess, SandboxError> {
    if program.trim().is_empty() || program.contains('\0') {
        return Err(SandboxError::EmptyProgram);
    }
    if let Some(dir) = &spec.workdir
        && !dir.is_dir()
    {
        return Err(SandboxError::InvalidWorkdir(dir.display().to_string()));
    }
    #[cfg(windows)]
    {
        let (env_pairs, stripped_env_vars) = build_filtered_env(spec, inherited_env);
        let crate::spawn_os::WindowsPipedLaunch {
            process: proc_inner,
            stdin,
            stdout,
            mut mechanisms,
            missing,
            keep,
        } = crate::spawn_os::spawn_windows_piped_for_platform(
            program, args, spec, &env_pairs, win_opts,
        )?;
        if spec.workdir.is_some() {
            push_unique(&mut mechanisms, EnforcedMechanism::WorkdirScoped);
        }
        push_unique(&mut mechanisms, EnforcedMechanism::EnvSanitized);
        let (effective_assurance, partial_reason) = summarize(spec.mode, &missing);
        let pid = proc_inner.id();
        Ok(ContainedProcess {
            pid,
            stdin,
            stdout,
            launch: ContainedLaunch {
                sandbox_report: SandboxReport {
                    mode: spec.mode,
                    effective_assurance,
                    stripped_env_vars,
                    workdir: spec.workdir.as_ref().map(|d| d.display().to_string()),
                    partial_reason,
                },
                enforced_mechanisms: mechanisms,
                keep,
            },
            inner: ContainedProcessInner::Win32(proc_inner),
        })
    }
    #[cfg(not(windows))]
    {
        use std::process::Stdio;
        let _ = win_opts;
        let mut prepared = prepare_contained_spawn(program, args, spec, inherited_env)?;
        prepared
            .command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = prepared
            .command
            .spawn()
            .map_err(|err| SandboxError::ProcessLaunch(err.to_string()))?;
        if let Err(err) = prepared.launch.attach(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        let pid = child.id();
        let stdin = child.stdin.take().map(child_stdin_to_file);
        let stdout = child.stdout.take().map(child_stdout_to_file);
        Ok(ContainedProcess {
            pid,
            stdin,
            stdout,
            launch: prepared.launch,
            inner: ContainedProcessInner::Std(child),
        })
    }
}

#[cfg(unix)]
fn child_stdin_to_file(pipe: std::process::ChildStdin) -> File {
    use std::os::fd::OwnedFd;
    File::from(OwnedFd::from(pipe))
}

#[cfg(unix)]
fn child_stdout_to_file(pipe: std::process::ChildStdout) -> File {
    use std::os::fd::OwnedFd;
    File::from(OwnedFd::from(pipe))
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
            0,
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
        let mut spec = engine_worker_spec(std::env::temp_dir(), Vec::new(), 0).unwrap();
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
        let spec = engine_worker_spec(std::env::temp_dir(), Vec::new(), 0).unwrap();
        let shell = std::env::var("ComSpec").unwrap();
        let env: Vec<(String, String)> = std::env::vars()
            .filter(|(k, _)| !k.is_empty() && !k.contains('='))
            .collect();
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

    #[cfg(windows)]
    #[allow(unsafe_code, reason = "query child token integrity level in test")]
    fn query_process_integrity_rid(proc_handle: std::os::windows::io::BorrowedHandle<'_>) -> u32 {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::{
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
        };
        use windows_sys::Win32::System::Threading::OpenProcessToken;

        let mut raw_tok: HANDLE = null_mut();
        // SAFETY: proc_handle is a live process handle and raw_tok receives an owned token handle.
        let ok = unsafe {
            OpenProcessToken(
                proc_handle.as_raw_handle() as HANDLE,
                TOKEN_QUERY,
                &raw mut raw_tok,
            )
        };
        assert_ne!(ok, 0, "OpenProcessToken failed");
        // SAFETY: raw_tok was checked non-zero above.
        let tok = unsafe { OwnedHandle::from_raw_handle(raw_tok as RawHandle) };
        let mut needed: u32 = 0;
        // SAFETY: queries buffer size into needed.
        unsafe {
            GetTokenInformation(
                tok.as_raw_handle() as HANDLE,
                TokenIntegrityLevel,
                null_mut(),
                0,
                &raw mut needed,
            );
        }
        assert!(needed > 0);
        let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let cap = u32::try_from(buf.len().saturating_mul(8)).unwrap_or(u32::MAX);
        // SAFETY: buf is 8-byte aligned and sized at least `needed` bytes.
        let got = unsafe {
            GetTokenInformation(
                tok.as_raw_handle() as HANDLE,
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast(),
                cap,
                &raw mut needed,
            )
        };
        assert_ne!(got, 0, "GetTokenInformation(TokenIntegrityLevel) failed");
        // SAFETY: kernel initialized TOKEN_MANDATORY_LABEL and its SID inside buf.
        unsafe {
            let tml = &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
            let count = *GetSidSubAuthorityCount(tml.Label.Sid);
            assert!(count >= 1);
            *GetSidSubAuthority(tml.Label.Sid, u32::from(count.saturating_sub(1)))
        }
    }

    #[cfg(windows)]
    #[allow(unsafe_code, reason = "query child mitigation policy in test")]
    fn query_process_mitigation_u32(
        proc_handle: std::os::windows::io::BorrowedHandle<'_>,
        policy: i32,
    ) -> u32 {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::Threading::GetProcessMitigationPolicy;

        let mut flags: u32 = 0;
        // SAFETY: proc_handle is live and flags is a 4-byte stack buffer matching policy struct size.
        let ok = unsafe {
            GetProcessMitigationPolicy(
                proc_handle.as_raw_handle() as HANDLE,
                policy,
                (&raw mut flags).cast(),
                std::mem::size_of::<u32>(),
            )
        };
        assert_ne!(ok, 0, "GetProcessMitigationPolicy({policy}) failed");
        flags
    }

    #[cfg(windows)]
    #[test]
    fn spawn_contained_piped_lowers_integrity_enforces_mitigations_and_pipes_stdio() {
        use grdr_schema::{WindowsChildIntegrity, WindowsChildMitigations};
        use windows_sys::Win32::System::Threading::{
            ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
            ProcessSystemCallDisablePolicy,
        };

        let spec = engine_worker_spec(std::env::temp_dir(), Vec::new(), 0).unwrap();
        let shell = std::env::var("ComSpec").unwrap();
        let env: Vec<(String, String)> = std::env::vars()
            .filter(|(k, _)| !k.is_empty() && !k.contains('='))
            .collect();

        let mut low = spawn_contained_piped(
            &shell,
            &["/c".into(), "echo ok && ping -n 5 127.0.0.1 >nul".into()],
            &spec,
            &env,
            WindowsChildLaunchOptions {
                integrity: WindowsChildIntegrity::Low,
                mitigations: WindowsChildMitigations::Strict,
                disable_child_processes: false,
                disable_admins: true,
                network_fenced_externally: true,
            },
        )
        .expect("spawn Low-IL strict child");
        assert!(
            low.launch
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsRestrictedToken)
        );
        assert!(
            low.launch
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsMitigationPolicy)
        );
        assert!(
            low.launch
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsJobObject)
        );
        assert_eq!(query_process_integrity_rid(low.process_handle()), 0x1000);
        assert_ne!(
            query_process_mitigation_u32(low.process_handle(), ProcessDynamicCodePolicy) & 1,
            0
        );
        assert_ne!(
            query_process_mitigation_u32(low.process_handle(), ProcessSystemCallDisablePolicy) & 1,
            0
        );
        assert_ne!(
            query_process_mitigation_u32(low.process_handle(), ProcessExtensionPointDisablePolicy)
                & 1,
            0
        );
        assert_ne!(
            query_process_mitigation_u32(low.process_handle(), ProcessImageLoadPolicy) & 0x7,
            0
        );
        assert!(
            low.launch
                .sandbox_report
                .partial_reason
                .as_deref()
                .is_some_and(|r| !r.contains("network not fenced")),
            "{:?}",
            low.launch.sandbox_report
        );
        let mut out = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(low.stdout.take().unwrap()),
            &mut out,
        )
        .unwrap();
        let _ = low.kill();
        let _ = low.wait();
        assert!(out.contains("ok"), "stdout pipe output: {out:?}");

        let mut med = spawn_contained_piped(
            &shell,
            &["/c".into(), "exit 3".into()],
            &spec,
            &env,
            WindowsChildLaunchOptions {
                integrity: WindowsChildIntegrity::Medium,
                mitigations: WindowsChildMitigations::Strict,
                disable_child_processes: true,
                disable_admins: true,
                network_fenced_externally: false,
            },
        )
        .expect("spawn Medium-IL strict child");
        assert_eq!(query_process_integrity_rid(med.process_handle()), 0x2000);
        assert_eq!(med.wait().unwrap().code(), Some(3));
    }

    /// Runs `sh -c script` as a contained engine worker in `data_dir` and returns its exit code.
    #[cfg(target_os = "linux")]
    fn run_engine_worker(data_dir: &std::path::Path, script: &str) -> i32 {
        let spec = engine_worker_spec(data_dir.to_path_buf(), vec!["/usr/bin".into()], 0).unwrap();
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
