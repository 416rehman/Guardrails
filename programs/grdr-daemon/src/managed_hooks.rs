// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keeps machine-wide managed agent settings reconciled on Protected endpoints by invoking the
//! trusted `grdr hook install --scope machine` worker (or `grdr-managed-hooks.service` on Linux).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use grdr_model::{FindingClass, FindingSeverity};
use serde::Deserialize;

use crate::child_loop::minimal_child_env;
use crate::runtime_loops::discover_trusted_worker_for_state_dir;
use crate::state::DaemonState;
use crate::state_health::ManagedHookFinding;

const INSTALL_ARGS: &[&str] = &[
    "hook", "install", "--scope", "machine", "--agent", "all", "--apply", "--json",
];
const MAX_WORKER_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_DIAGNOSTIC_CHARS: usize = 240;
const DEFAULT_WORKER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallerKind {
    GrdrJson,
    #[cfg(target_os = "linux")]
    SystemdUnit,
}

struct Installer {
    executable: PathBuf,
    args: Vec<String>,
    kind: InstallerKind,
    verify_protected: bool,
}

struct ActiveWorker {
    child: Child,
    stdout_reader: Option<JoinHandle<String>>,
    stderr_reader: Option<JoinHandle<String>>,
    started_at: Instant,
    kind: InstallerKind,
}

#[derive(Debug, Deserialize)]
struct MachineReconcileSummary {
    agents: Vec<MachineAgentReport>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReconcileStatus {
    Reconciled,
    UntrustedPath,
    AwaitingOwner,
    Failed,
    #[serde(other)]
    Other,
}

#[derive(Debug, Deserialize)]
struct MachineAgentReport {
    agent: String,
    path: Option<String>,
    status: ReconcileStatus,
    detail: Option<String>,
}

pub(crate) struct ManagedHooks {
    installer: Option<Installer>,
    worker: Option<ActiveWorker>,
    timeout: Duration,
}

impl ManagedHooks {
    pub(crate) fn new(protected: bool, state_dir: &Path) -> Self {
        let installer = protected.then(|| resolve_installer(state_dir)).flatten();
        Self {
            installer,
            worker: None,
            timeout: DEFAULT_WORKER_TIMEOUT,
        }
    }

    pub(crate) fn poll(&mut self, state: &DaemonState) {
        let Some(active) = &mut self.worker else {
            return;
        };
        match active.child.try_wait() {
            Ok(Some(status)) => {
                if let Some(finished) = self.worker.take() {
                    handle_worker_exit(finished, status, state);
                }
            }
            Ok(None) => {
                if active.started_at.elapsed() >= self.timeout
                    && let Some(mut timed_out) = self.worker.take()
                {
                    let _ = timed_out.child.kill();
                    let _ = timed_out.child.wait();
                    let _ = drain_worker_pipes(&mut timed_out);
                    tracing::warn!(
                        timeout_s = self.timeout.as_secs(),
                        "GRDR-DAEM-0004: managed settings worker timed out and was terminated"
                    );
                    record_worker_fault(
                        state,
                        "managed-hooks:timeout",
                        "managed-hooks.worker-timeout",
                        "managed settings reconciliation timed out and was terminated".to_owned(),
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "GRDR-DAEM-0004: could not inspect managed settings worker"
                );
                if let Some(mut broken) = self.worker.take() {
                    let _ = broken.child.kill();
                    let _ = broken.child.wait();
                    let _ = drain_worker_pipes(&mut broken);
                }
                record_worker_fault(
                    state,
                    "managed-hooks:poll-error",
                    "managed-hooks.reconcile-failed",
                    format!("failed inspecting managed settings worker: {error}"),
                );
            }
        }
    }

    pub(crate) fn reconcile(&mut self, state: &DaemonState) {
        self.poll(state);
        if self.worker.is_some() {
            return;
        }
        let Some(installer) = &self.installer else {
            return;
        };
        if installer.verify_protected
            && let Err(error) =
                grdr_peer_os::fs_open::verify_executable_path(&installer.executable, true)
        {
            tracing::warn!(
                %error,
                "GRDR-DAEM-0004: managed settings installer could not be verified"
            );
            record_worker_fault(
                state,
                "managed-hooks:unverified-installer",
                "managed-hooks.reconcile-failed",
                format!("managed settings installer verification failed: {error}"),
            );
            return;
        }

        let mut cmd = Command::new(&installer.executable);
        cmd.args(&installer.args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in minimal_child_env() {
            cmd.env(key, value);
        }
        match cmd.spawn() {
            Ok(mut child) => {
                let stdout_reader = child
                    .stdout
                    .take()
                    .map(|pipe| std::thread::spawn(move || read_bounded_pipe(pipe)));
                let stderr_reader = child
                    .stderr
                    .take()
                    .map(|pipe| std::thread::spawn(move || read_bounded_pipe(pipe)));
                self.worker = Some(ActiveWorker {
                    child,
                    stdout_reader,
                    stderr_reader,
                    started_at: Instant::now(),
                    kind: installer.kind,
                });
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "GRDR-DAEM-0004: could not start managed settings worker"
                );
                record_worker_fault(
                    state,
                    "managed-hooks:spawn-failed",
                    "managed-hooks.reconcile-failed",
                    format!("could not start managed settings worker: {error}"),
                );
            }
        }
    }
}

impl Drop for ManagedHooks {
    fn drop(&mut self) {
        if let Some(mut active) = self.worker.take() {
            let _ = active.child.kill();
            let _ = active.child.wait();
            let _ = drain_worker_pipes(&mut active);
        }
    }
}

#[cfg(windows)]
pub(crate) fn enforce_windows_service_network_isolation(state: &DaemonState) {
    match grdr_peer_os::current_process_service_sid() {
        Ok(Some(service_sid)) => {
            match grdr_sensor_windows::wfp::plan_service_wfp_filters(std::slice::from_ref(
                &service_sid,
            ))
            .and_then(|plan| grdr_sensor_windows::win_wfp::apply_wfp_sublayer_plan(&plan))
            {
                Ok(applied) if applied.applied => {
                    tracing::info!(
                        service_sid = %service_sid,
                        filters = applied.filter_ids.len(),
                        "applied persistent WFP outbound block for grdr-daemon service SID"
                    );
                }
                Ok(applied) => {
                    tracing::warn!(
                        service_sid = %service_sid,
                        detail = %applied.detail,
                        "GRDR-DAEM-0004: persistent WFP service-SID outbound block not applied"
                    );
                    state.set_managed_hooks_degraded(format!("wfp-service-sid:{}", applied.detail));
                }
                Err(err) => {
                    tracing::warn!(
                        service_sid = %service_sid,
                        error = %err,
                        "GRDR-DAEM-0004: failed applying persistent WFP service-SID outbound block"
                    );
                    state.set_managed_hooks_degraded(format!("wfp-service-sid:{err}"));
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(
                error = %err,
                "GRDR-DAEM-0004: failed querying Windows service SID for WFP isolation"
            );
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn enforce_windows_service_network_isolation(_state: &DaemonState) {}

fn resolve_installer(state_dir: &Path) -> Option<Installer> {
    #[cfg(target_os = "linux")]
    if std::env::var_os("INVOCATION_ID").is_some()
        && let Some(systemctl) = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&[
            "/usr/bin/systemctl",
            "/bin/systemctl",
        ])
    {
        return Some(Installer {
            executable: systemctl,
            args: vec!["start".to_owned(), "grdr-managed-hooks.service".to_owned()],
            kind: InstallerKind::SystemdUnit,
            verify_protected: true,
        });
    }
    discover_trusted_worker_for_state_dir("grdr", true, Some(state_dir))
        .ok()
        .map(|executable| Installer {
            executable,
            args: INSTALL_ARGS.iter().map(|s| (*s).to_owned()).collect(),
            kind: InstallerKind::GrdrJson,
            verify_protected: true,
        })
}

fn handle_worker_exit(mut worker: ActiveWorker, status: ExitStatus, state: &DaemonState) {
    let (stdout, stderr) = drain_worker_pipes(&mut worker);

    if worker.kind == InstallerKind::GrdrJson
        && let Ok(summary) = serde_json::from_str::<MachineReconcileSummary>(stdout.trim())
    {
        process_reconcile_summary(&summary, status, &stderr, state);
        return;
    }

    if status.success() {
        state.retain_managed_hook_issues(&BTreeSet::new());
        state.set_managed_hooks_degraded(String::new());
    } else {
        let diag = compact_diagnostic(&stderr, &format!("worker exited with {status}"));
        tracing::warn!(
            %status,
            detail = %diag,
            "GRDR-DAEM-0004: managed hook settings could not be applied"
        );
        record_worker_fault(
            state,
            "managed-hooks:worker-failed",
            "managed-hooks.reconcile-failed",
            diag,
        );
    }
}

fn process_reconcile_summary(
    summary: &MachineReconcileSummary,
    status: ExitStatus,
    stderr: &str,
    state: &DaemonState,
) {
    let mut active_issues = BTreeSet::new();
    let mut first_degraded: Option<String> = None;

    for report in &summary.agents {
        let target = report.path.clone().unwrap_or_else(|| report.agent.clone());
        match report.status {
            ReconcileStatus::Reconciled => {
                tracing::info!(
                    agent = %report.agent,
                    path = %target,
                    "managed hook drift detected and repaired"
                );
                state.record_managed_hook_finding(ManagedHookFinding {
                    dedup_key: None,
                    agent_name: &report.agent,
                    class: FindingClass::Other,
                    finding_class_other: Some("config.change".to_owned()),
                    severity: FindingSeverity::Medium,
                    title: "managed-hooks.config.change",
                    summary: format!(
                        "Detected drift and restored machine-wide managed settings for {}",
                        report.agent
                    ),
                    target,
                });
            }
            ReconcileStatus::UntrustedPath => {
                let key = format!("untrusted:{}", report.agent);
                active_issues.insert(key.clone());
                let detail = report
                    .detail
                    .clone()
                    .unwrap_or_else(|| "untrusted managed settings path".to_owned());
                if first_degraded.is_none() {
                    first_degraded = Some(format!("managed-hooks:untrusted-path:{}", report.agent));
                }
                state.record_managed_hook_finding(ManagedHookFinding {
                    dedup_key: Some(&key),
                    agent_name: &report.agent,
                    class: FindingClass::Tamper,
                    finding_class_other: None,
                    severity: FindingSeverity::High,
                    title: "managed-hooks.untrusted-path",
                    summary: compact_diagnostic(&detail, "untrusted managed settings ancestor"),
                    target,
                });
            }
            ReconcileStatus::AwaitingOwner => {
                let key = format!("awaiting-owner:{}", report.agent);
                active_issues.insert(key.clone());
                let detail = report
                    .detail
                    .clone()
                    .unwrap_or_else(|| "device management policy lacks managed hook".to_owned());
                if first_degraded.is_none() {
                    first_degraded = Some(format!("managed-hooks:awaiting-owner:{}", report.agent));
                }
                state.record_managed_hook_finding(ManagedHookFinding {
                    dedup_key: Some(&key),
                    agent_name: &report.agent,
                    class: FindingClass::CoverageGap,
                    finding_class_other: None,
                    severity: FindingSeverity::Medium,
                    title: "managed-hooks.awaiting-owner",
                    summary: compact_diagnostic(&detail, "shadowed by device management"),
                    target,
                });
            }
            ReconcileStatus::Failed => {
                let key = format!("failed:{}", report.agent);
                active_issues.insert(key.clone());
                let detail = report
                    .detail
                    .clone()
                    .unwrap_or_else(|| compact_diagnostic(stderr, "reconciliation failed"));
                if first_degraded.is_none() {
                    first_degraded = Some(format!("managed-hooks:failed:{}", report.agent));
                }
                state.record_managed_hook_finding(ManagedHookFinding {
                    dedup_key: Some(&key),
                    agent_name: &report.agent,
                    class: FindingClass::CoverageGap,
                    finding_class_other: None,
                    severity: FindingSeverity::Medium,
                    title: "managed-hooks.reconcile-failed",
                    summary: compact_diagnostic(&detail, "managed hook reconciliation failed"),
                    target,
                });
            }
            ReconcileStatus::Other => {}
        }
    }

    if !status.success() && first_degraded.is_none() {
        let diag = compact_diagnostic(stderr, &format!("worker exited with {status}"));
        let key = "worker:failed".to_owned();
        active_issues.insert(key.clone());
        first_degraded = Some("managed-hooks:worker-failed".to_owned());
        state.record_managed_hook_finding(ManagedHookFinding {
            dedup_key: Some(&key),
            agent_name: "",
            class: FindingClass::CoverageGap,
            finding_class_other: None,
            severity: FindingSeverity::Medium,
            title: "managed-hooks.reconcile-failed",
            summary: diag,
            target: "managed-hooks".to_owned(),
        });
    }

    state.retain_managed_hook_issues(&active_issues);
    state.set_managed_hooks_degraded(first_degraded.unwrap_or_default());
}

fn record_worker_fault(state: &DaemonState, degraded: &str, title: &'static str, summary: String) {
    let mut active = BTreeSet::new();
    active.insert(degraded.to_owned());
    state.record_managed_hook_finding(ManagedHookFinding {
        dedup_key: Some(degraded),
        agent_name: "",
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::Medium,
        title,
        summary,
        target: "managed-hooks".to_owned(),
    });
    state.retain_managed_hook_issues(&active);
    state.set_managed_hooks_degraded(degraded.to_owned());
}

fn drain_worker_pipes(worker: &mut ActiveWorker) -> (String, String) {
    let stdout = worker
        .stdout_reader
        .take()
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr = worker
        .stderr_reader
        .take()
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    (stdout, stderr)
}

fn read_bounded_pipe(mut pipe: impl std::io::Read) -> String {
    let cap = usize::try_from(MAX_WORKER_OUTPUT_BYTES).unwrap_or(usize::MAX);
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let remaining = cap.saturating_sub(kept.len());
                if remaining > 0 {
                    let take = read.min(remaining);
                    if let Some(bytes) = chunk.get(..take) {
                        kept.extend_from_slice(bytes);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

fn compact_diagnostic(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    trimmed.chars().take(MAX_DIAGNOSTIC_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{Finding, InstallProfile};

    const TEST_WORKER_TIMEOUT: Duration = Duration::from_secs(15);

    // Avoid powershell.exe here: under env_clear() it hangs past 60s on Windows Server 2025 CI.
    #[cfg(windows)]
    fn windows_cmd_worker(root: &Path, script_body: &str) -> (PathBuf, Vec<String>) {
        let cmd_exe =
            PathBuf::from(grdr_peer_os::windows_system_directory().expect("system32 directory"))
                .join("cmd.exe");
        let script_path = root.join("worker.cmd");
        std::fs::write(&script_path, format!("@echo off\r\n{script_body}\r\n"))
            .expect("write worker script");
        (
            cmd_exe,
            vec![
                "/D".to_owned(),
                "/C".to_owned(),
                script_path.display().to_string(),
            ],
        )
    }

    fn test_daemon_state(tag: &str) -> (PathBuf, DaemonState) {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-daem-mh-{tag}-{}", uuid::Uuid::now_v7()));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("initialize daemon state");
        (base, state)
    }

    fn read_findings(state: &DaemonState) -> Vec<Finding> {
        let state_dir = state.inner.lock().unwrap().state_dir.clone();
        let path =
            crate::engine_snapshot::engine_state_dir(&state_dir).join("findings-spool.jsonl");
        let raw = std::fs::read_to_string(&path).unwrap_or_default();
        raw.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Finding>(line).unwrap())
            .collect()
    }

    #[test]
    fn daemon_reconciliation_repairs_drifted_managed_file_and_records_config_change_finding() {
        let (root, state) = test_daemon_state("drift");
        let target_file = root.join("managed-settings.json");
        let expected = "{\"allowManagedHooksOnly\":true}\n";
        std::fs::write(&target_file, "{\"tampered\":true}\n").unwrap();

        #[cfg(windows)]
        let (exe, args) = {
            let expected_file = root.join("expected.json");
            let reply_file = root.join("reply.json");
            std::fs::write(&expected_file, expected).unwrap();
            let reply = serde_json::json!({
                "agents": [{
                    "agent": "claude-code",
                    "path": target_file.display().to_string(),
                    "status": "reconciled",
                    "detail": serde_json::Value::Null,
                }]
            });
            std::fs::write(&reply_file, format!("{reply}\n")).unwrap();
            windows_cmd_worker(
                &root,
                &format!(
                    "copy /Y \"{}\" \"{}\" >NUL || exit /b 1\r\ntype \"{}\"",
                    expected_file.display(),
                    target_file.display(),
                    reply_file.display()
                ),
            )
        };
        #[cfg(not(windows))]
        let (exe, args) = {
            let script = format!(
                "printf '{{\"allowManagedHooksOnly\":true}}\\n' > '{}'; printf '{{\"agents\":[{{\"agent\":\"claude-code\",\"path\":\"{}\",\"status\":\"reconciled\",\"detail\":null}}]}}\\n'",
                target_file.display(),
                target_file.display()
            );
            (PathBuf::from("/bin/sh"), vec!["-c".to_owned(), script])
        };

        let mut hooks = ManagedHooks {
            installer: Some(Installer {
                executable: exe,
                args,
                kind: InstallerKind::GrdrJson,
                verify_protected: false,
            }),
            worker: None,
            timeout: TEST_WORKER_TIMEOUT,
        };
        hooks.reconcile(&state);
        assert!(hooks.worker.is_some(), "reconciler worker should spawn");

        let deadline = Instant::now() + TEST_WORKER_TIMEOUT;
        while hooks.worker.is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            hooks.poll(&state);
        }
        assert!(hooks.worker.is_none(), "reconciler worker should finish");
        assert_eq!(std::fs::read_to_string(&target_file).unwrap(), expected);
        assert!(
            state.health_summary().degraded_reason.is_empty(),
            "clean drift repair must not leave daemon degraded: {}",
            state.health_summary().degraded_reason
        );

        let findings = read_findings(&state);
        assert!(
            findings.iter().any(|f| f.class == FindingClass::Other
                && f.finding_class_other.as_deref() == Some("config.change")
                && f.agent_name == "claude-code"),
            "expected config.change finding after drift repair, got: {findings:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn untrusted_path_and_awaiting_owner_emit_deduplicated_findings_and_degraded_reason() {
        let (root, state) = test_daemon_state("degraded");
        let ok_status = Command::new(if cfg!(windows) { "cmd" } else { "true" })
            .args(if cfg!(windows) {
                &["/C", "exit 0"][..]
            } else {
                &[][..]
            })
            .status()
            .unwrap();
        let summary = MachineReconcileSummary {
            agents: vec![
                MachineAgentReport {
                    agent: "cursor".into(),
                    path: Some("C:\\ProgramData\\Cursor".into()),
                    status: ReconcileStatus::UntrustedPath,
                    detail: Some("ancestor owned by unprivileged user".into()),
                },
                MachineAgentReport {
                    agent: "claude-code".into(),
                    path: Some("C:\\Program Files\\ClaudeCode\\50-grdr.json".into()),
                    status: ReconcileStatus::AwaitingOwner,
                    detail: Some("MDM policy present without Guardrails hook".into()),
                },
            ],
        };

        process_reconcile_summary(&summary, ok_status, "", &state);
        process_reconcile_summary(&summary, ok_status, "", &state);

        assert_eq!(
            state.health_summary().degraded_reason,
            "managed-hooks:untrusted-path:cursor"
        );
        let findings = read_findings(&state);
        let tamper_count = findings
            .iter()
            .filter(|f| f.class == FindingClass::Tamper && f.agent_name == "cursor")
            .count();
        let awaiting_count = findings
            .iter()
            .filter(|f| f.class == FindingClass::CoverageGap && f.agent_name == "claude-code")
            .count();
        assert_eq!(tamper_count, 1, "tamper findings must be deduplicated");
        assert_eq!(
            awaiting_count, 1,
            "awaiting-owner findings must be deduplicated"
        );

        let clean = MachineReconcileSummary {
            agents: vec![MachineAgentReport {
                agent: "cursor".into(),
                path: Some("C:\\ProgramData\\Cursor\\hooks.json".into()),
                status: ReconcileStatus::Other,
                detail: None,
            }],
        };
        process_reconcile_summary(&clean, ok_status, "", &state);
        assert!(state.health_summary().degraded_reason.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn worker_emitting_large_stderr_completes_without_pipe_deadlock() {
        let (root, state) = test_daemon_state("large-stderr");
        #[cfg(windows)]
        let (exe, args) = {
            let stderr_file = root.join("stderr.txt");
            let reply_file = root.join("reply.json");
            std::fs::write(&stderr_file, vec![b'x'; 131_072]).unwrap();
            std::fs::write(&reply_file, "{\"agents\":[]}\n").unwrap();
            windows_cmd_worker(
                &root,
                &format!(
                    "type \"{}\" 1>&2 || exit /b 1\r\ntype \"{}\"",
                    stderr_file.display(),
                    reply_file.display()
                ),
            )
        };
        #[cfg(not(windows))]
        let (exe, args) = {
            let script = "awk 'BEGIN { for (i=0; i<131072; i++) printf \"x\" }' >&2; printf '{\"agents\":[]}\\n'";
            (
                PathBuf::from("/bin/sh"),
                vec!["-c".to_owned(), script.to_owned()],
            )
        };
        let mut hooks = ManagedHooks {
            installer: Some(Installer {
                executable: exe,
                args,
                kind: InstallerKind::GrdrJson,
                verify_protected: false,
            }),
            worker: None,
            timeout: TEST_WORKER_TIMEOUT,
        };
        hooks.reconcile(&state);
        let deadline = Instant::now() + TEST_WORKER_TIMEOUT;
        while hooks.worker.is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
            hooks.poll(&state);
        }
        assert!(
            hooks.worker.is_none(),
            "large stderr must not deadlock worker"
        );
        assert!(
            state.health_summary().degraded_reason.is_empty(),
            "large stderr must not leave daemon degraded: {}",
            state.health_summary().degraded_reason
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
