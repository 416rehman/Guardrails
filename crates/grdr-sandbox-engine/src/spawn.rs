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
//! - Windows: an ephemeral zero-capability AppContainer (or LUA restricted token for non-fenced
//!   tools), Low Mandatory Label + scoped NTFS ACLs on the workspace, an anonymous job object
//!   (kill on close, no breakaway, UI restrictions and the spec's limits), exploit mitigations,
//!   and explicit `HANDLE_LIST` anonymous stdio pipes.
//!
//! The report names every field of the spec the launch could not enforce, so a worker is never
//! reported contained beyond what the OS applied.

use std::io;
use std::process::{Child, ChildStdin, ChildStdout, ExitStatus, Stdio};

use grdr_model::AssuranceLevel;

use crate::env_policy::build_filtered_env;
use crate::policy::{EnforcedMechanism, OsContainmentSpec};
use crate::spawn_os::{PlatformKeep, SpawnBackend, contain_for_platform};
use crate::{ContainmentMode, SandboxError, SandboxReport};

/// The health condition (docs/design/11 section 2) a worker launch with a missing element sets; its
/// detail is the report's partial reason.
pub const ENGINE_SANDBOX_PARTIAL: &str = "engine-sandbox-partial";

/// Stdio redirection configuration for [`ContainedCommand::spawn_contained`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainedStdio {
    Piped,
    PipedInheritStderr,
    None,
}

/// Running worker process started via [`ContainedCommand::spawn_contained`] or [`Self::from_std`].
#[derive(Debug)]
pub struct ContainedChild(ChildHandle);

#[derive(Debug)]
enum ChildHandle {
    Std(Child),
    #[cfg(windows)]
    Win32(crate::windows_spawn::Win32ContainedProcess),
}

/// What a contained worker launch enforces, and the OS objects that must outlive the process.
#[derive(Debug)]
pub struct ContainedLaunch {
    pub sandbox_report: SandboxReport,
    pub enforced_mechanisms: Vec<EnforcedMechanism>,
    #[cfg_attr(
        not(windows),
        allow(
            dead_code,
            reason = "Windows job/token handles are read at spawn; macOS Seatbelt profile file outlives launch until drop"
        )
    )]
    keep: PlatformKeep,
}

/// A worker command with containment attached, and the launch record that goes with it.
pub struct ContainedCommand {
    backend: SpawnBackend,
    pub launch: ContainedLaunch,
}

impl ContainedStdio {
    #[must_use]
    pub const fn piped() -> Self {
        Self::Piped
    }

    #[must_use]
    pub const fn piped_inherit_stderr() -> Self {
        Self::PipedInheritStderr
    }

    #[must_use]
    pub const fn none() -> Self {
        Self::None
    }

    #[must_use]
    pub const fn stdin_piped(self) -> bool {
        matches!(self, Self::Piped | Self::PipedInheritStderr)
    }

    #[must_use]
    pub const fn stdout_piped(self) -> bool {
        matches!(self, Self::Piped | Self::PipedInheritStderr)
    }

    #[must_use]
    pub const fn stderr_inherit(self) -> bool {
        matches!(self, Self::PipedInheritStderr)
    }
}

impl ContainedChild {
    #[must_use]
    pub const fn from_std(child: Child) -> Self {
        Self(ChildHandle::Std(child))
    }

    #[must_use]
    pub fn id(&self) -> u32 {
        match &self.0 {
            ChildHandle::Std(child) => child.id(),
            #[cfg(windows)]
            ChildHandle::Win32(proc) => proc.id(),
        }
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        match &mut self.0 {
            ChildHandle::Std(child) => child.stdin.take(),
            #[cfg(windows)]
            ChildHandle::Win32(proc) => proc.take_stdin(),
        }
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        match &mut self.0 {
            ChildHandle::Std(child) => child.stdout.take(),
            #[cfg(windows)]
            ChildHandle::Win32(proc) => proc.take_stdout(),
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.0 {
            ChildHandle::Std(child) => child.try_wait(),
            #[cfg(windows)]
            ChildHandle::Win32(proc) => proc.try_wait(),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.0 {
            ChildHandle::Std(child) => child.wait(),
            #[cfg(windows)]
            ChildHandle::Win32(proc) => proc.wait(),
        }
    }

    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.0 {
            ChildHandle::Std(child) => child.kill(),
            #[cfg(windows)]
            ChildHandle::Win32(proc) => proc.kill(),
        }
    }

    pub fn std_child_mut(&mut self) -> Option<&mut Child> {
        match &mut self.0 {
            ChildHandle::Std(child) => Some(child),
            #[cfg(windows)]
            ChildHandle::Win32(_) => None,
        }
    }

    #[cfg(windows)]
    #[must_use]
    pub fn windows_process_handle(&self) -> Option<std::os::windows::io::BorrowedHandle<'_>> {
        use std::os::windows::io::AsHandle as _;
        match &self.0 {
            ChildHandle::Std(child) => Some(child.as_handle()),
            ChildHandle::Win32(proc) => Some(proc.borrowed_process_handle()),
        }
    }
}

impl std::fmt::Debug for ContainedCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainedCommand")
            .field("launch", &self.launch)
            .finish()
    }
}

impl ContainedCommand {
    #[cfg(unix)]
    pub fn unix_command_mut(&mut self) -> Option<&mut std::process::Command> {
        match &mut self.backend {
            SpawnBackend::Std(cmd) => Some(cmd),
        }
    }

    #[must_use]
    pub fn env_names(&self) -> Vec<String> {
        match &self.backend {
            SpawnBackend::Std(cmd) => cmd
                .get_envs()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect(),
            #[cfg(windows)]
            SpawnBackend::Win32(plan) => plan.env_pairs.iter().map(|(k, _)| k.clone()).collect(),
        }
    }

    pub fn spawn_contained(
        self,
        stdio: ContainedStdio,
    ) -> Result<(ContainedChild, ContainedLaunch), SandboxError> {
        let Self { backend, launch } = self;
        match backend {
            SpawnBackend::Std(mut cmd) => {
                cmd.stdin(if stdio.stdin_piped() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                });
                cmd.stdout(if stdio.stdout_piped() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                });
                cmd.stderr(if stdio.stderr_inherit() {
                    Stdio::inherit()
                } else {
                    Stdio::null()
                });
                let child = cmd
                    .spawn()
                    .map_err(|err| SandboxError::ProcessLaunch(err.to_string()))?;
                Ok((ContainedChild(ChildHandle::Std(child)), launch))
            }
            #[cfg(windows)]
            SpawnBackend::Win32(plan) => {
                let mut launch = launch;
                let proc = crate::windows_spawn::spawn_windows_contained_worker(
                    *plan,
                    stdio,
                    &mut launch.keep.win,
                )?;
                Ok((ContainedChild(ChildHandle::Win32(proc)), launch))
            }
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
    let mut outcome = contain_for_platform(program, args, spec, &env_pairs)?;
    let mut mechanisms = outcome.mechanisms;
    if let Some(dir) = &spec.workdir {
        outcome.backend.set_workdir(dir);
        push_unique(&mut mechanisms, EnforcedMechanism::WorkdirScoped);
    }
    outcome.backend.set_filtered_env(&env_pairs);
    push_unique(&mut mechanisms, EnforcedMechanism::EnvSanitized);

    let (effective_assurance, partial_reason) = summarize(spec.mode, &outcome.missing);
    Ok(ContainedCommand {
        backend: outcome.backend,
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
        let envs = contained.env_names();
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
        #[cfg(windows)]
        {
            assert!(
                contained
                    .launch
                    .enforced_mechanisms
                    .contains(&EnforcedMechanism::WindowsJobObject)
            );
            assert!(
                contained
                    .launch
                    .enforced_mechanisms
                    .contains(&EnforcedMechanism::WindowsRestrictedToken)
            );
            assert!(
                contained
                    .launch
                    .enforced_mechanisms
                    .contains(&EnforcedMechanism::WindowsMitigationPolicy)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_engine_worker_achieves_full_containment_and_blocks_outside_and_network() {
        let base = std::env::temp_dir().join(format!("grdr-win-spawn-test-{}", std::process::id()));
        let bin_dir = base.join("bin");
        let work_dir = base.join("engine-work");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&bin_dir).expect("create bin dir");
        std::fs::create_dir_all(&work_dir).expect("create workdir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let spec = engine_worker_spec(work_dir.clone(), Vec::new(), 0).expect("engine spec");
        let exe = std::env::current_exe().expect("test exe");
        let bin_exe = bin_dir.join(exe.file_name().expect("exe name"));
        std::fs::copy(&exe, &bin_exe).expect("copy test exe into private bin dir");
        let exe_str = bin_exe.to_string_lossy().into_owned();
        let outside_target = outside_dir.join("escape.txt");
        let net_probe_listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind host probe listener");
        let net_probe_addr = net_probe_listener
            .local_addr()
            .expect("host probe listener addr")
            .to_string();
        let env: Vec<(String, String)> = vec![
            (
                "GRDR_PROBE_WORK".into(),
                work_dir.to_string_lossy().into_owned(),
            ),
            (
                "GRDR_PROBE_OUTSIDE".into(),
                outside_target.to_string_lossy().into_owned(),
            ),
            ("GRDR_PROBE_ADDR".into(), net_probe_addr),
        ];
        let mut spec = spec;
        spec.extra_allow_env.push("GRDR_PROBE_WORK".into());
        spec.extra_allow_env.push("GRDR_PROBE_OUTSIDE".into());
        spec.extra_allow_env.push("GRDR_PROBE_ADDR".into());

        let contained = prepare_contained_spawn(
            &exe_str,
            &[
                "--exact".into(),
                "spawn::tests::windows_appcontainer_probe_child".into(),
                "--ignored".into(),
                "--nocapture".into(),
            ],
            &spec,
            &env,
        )
        .expect("prepare contained windows spawn");
        let report = &contained.launch.sandbox_report;
        assert_eq!(report.effective_assurance, AssuranceLevel::Al3Contained);
        assert_eq!(report.partial_reason, None);
        assert!(
            contained
                .launch
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsRestrictedToken)
        );

        let (mut child, _launch) = contained
            .spawn_contained(ContainedStdio::piped())
            .expect("spawn AppContainer probe");
        drop(child.take_stdin());
        let mut stdout = child.take_stdout().expect("piped stdout");
        let reader = std::thread::spawn(move || {
            let mut output = String::new();
            let _ = std::io::Read::read_to_string(&mut stdout, &mut output);
            output
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll probe child") {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("probe child timed out after 15s");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let output = reader.join().unwrap_or_default();
        drop(net_probe_listener);
        assert!(status.success(), "probe exited {status:?}: {output}");
        assert!(output.contains("INSIDE_OK"), "{output}");
        assert!(output.contains("OUTSIDE_DENIED"), "{output}");
        assert!(output.contains("NET_DENIED"), "{output}");
        assert!(output.contains("CHILD_DENIED"), "{output}");
        assert!(!outside_target.exists());
        assert!(work_dir.join("inside.txt").is_file());
        drop(_launch);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_engine_worker_without_a_process_cap_is_reported_partial() {
        let mut spec = engine_worker_spec(std::env::temp_dir(), Vec::new(), 0).unwrap();
        assert_eq!(spec.active_process_limit, 1);
        let helpers = engine_worker_spec(std::env::temp_dir(), Vec::new(), 2).unwrap();
        assert_eq!(helpers.active_process_limit, 3);
        spec.active_process_limit = 0;
        let contained = prepare_contained_spawn("grdr-engine.exe", &[], &spec, &[]).unwrap();
        let report = &contained.launch.sandbox_report;
        assert_eq!(report.effective_assurance, AssuranceLevel::Al2Guided);
        assert!(
            report
                .partial_reason
                .as_deref()
                .is_some_and(|r| r.contains("child processes"))
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "invoked by windows_engine_worker_achieves_full_containment_and_blocks_outside_and_network"]
    fn windows_appcontainer_probe_child() {
        if std::env::var("GRDR_CONTAINED").as_deref() != Ok("1") {
            return;
        }
        let work = std::env::var("GRDR_PROBE_WORK").expect("work env");
        let outside = std::env::var("GRDR_PROBE_OUTSIDE").expect("outside env");
        let probe_addr = std::env::var("GRDR_PROBE_ADDR").expect("addr env");
        std::fs::write(std::path::Path::new(&work).join("inside.txt"), b"ok")
            .expect("write inside workdir");
        println!("INSIDE_OK");
        let outside_res = std::fs::write(&outside, b"escape");
        assert!(
            outside_res.is_err(),
            "outside write unexpectedly succeeded: {outside_res:?}"
        );
        println!("OUTSIDE_DENIED");
        let loopback_addr: std::net::SocketAddr = probe_addr.parse().expect("parse loopback addr");
        let net_res =
            std::net::TcpStream::connect_timeout(&loopback_addr, std::time::Duration::from_secs(2));
        assert!(
            net_res.is_err(),
            "AppContainer zero-cap child unexpectedly connected to host loopback TCP: {net_res:?}"
        );
        let wan_addr: std::net::SocketAddr = "192.0.2.1:80".parse().expect("parse wan addr");
        let wan_res =
            std::net::TcpStream::connect_timeout(&wan_addr, std::time::Duration::from_secs(2));
        assert!(
            wan_res.is_err(),
            "AppContainer zero-cap child unexpectedly reached outbound TCP: {wan_res:?}"
        );
        println!("NET_DENIED");
        let child_res = std::process::Command::new(std::env::current_exe().expect("own exe"))
            .arg("--list")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        assert!(
            child_res.as_ref().map_or(true, |status| !status.success()),
            "contained worker started a child process: {child_res:?}"
        );
        println!("CHILD_DENIED");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }

    /// Runs `sh -c script` as a contained engine worker in `data_dir` and returns its exit code.
    #[cfg(target_os = "linux")]
    fn run_engine_worker(data_dir: &std::path::Path, script: &str) -> i32 {
        let spec = engine_worker_spec(data_dir.to_path_buf(), vec!["/usr/bin".into()], 0).unwrap();
        let env = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
        let contained =
            prepare_contained_spawn("/bin/sh", &["-c".into(), script.into()], &spec, &env).unwrap();
        let (mut child, _launch) = contained.spawn_contained(ContainedStdio::none()).unwrap();
        let status = child.wait().unwrap();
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
