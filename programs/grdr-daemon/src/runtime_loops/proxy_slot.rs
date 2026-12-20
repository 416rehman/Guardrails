// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Supervised `grdr-proxy` lifecycle slot, OS parent-death binding, and limits-driven restart backoff.

use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;

use grdr_peer_os::unix_parent_death::install_parent_death_signal;
#[cfg(windows)]
use grdr_peer_os::win_job::KillOnCloseJob;
use grdr_peer_os::{OsPeerReader, PeerReader};

use crate::child_loop::minimal_child_env;
use crate::child_loop::pinned_binary::{VerifiedBinary, verify_binary_ancestors_and_file};
#[cfg(windows)]
use crate::state::now_wall;
use crate::state::{DaemonState, ProcessIdentity, SupervisedProxyIdentity};
use crate::supervisor::SupervisorError;
use crate::supervisor::scm_proxy::{
    ScmProxyWorker, spawn_scm_proxy_worker, use_windows_protected_proxy_scm,
};

/// Supervised `grdr-proxy` process slot owned by the daemon main loop.
pub(crate) struct ProxyProcessSlot {
    pub(crate) spec: Option<ProxyRestartSpec>,
    process: Option<SupervisedProxyProcess>,
    pending_scm_start: Option<JoinHandle<Result<ScmProxyWorker, SupervisorError>>>,
    pending_scm_stop: Option<JoinHandle<()>>,
    retry_not_before_s: i64,
}

/// Configuration needed to launch and supervise the sibling `grdr-proxy` process.
#[derive(Clone, Debug)]
pub(crate) struct ProxyRestartSpec {
    pub(crate) bin_path: PathBuf,
    pub(crate) protected_profile: bool,
    pub(crate) decide_endpoint: Option<String>,
    pub(crate) local_endpoint: Option<String>,
    pub(crate) control_endpoint: Option<String>,
    pub(crate) http_port: Option<u16>,
    pub(crate) tunnel_port: Option<u16>,
    pub(crate) state_dir: PathBuf,
}

enum SupervisedProxyProcess {
    Inherited {
        child: Child,
        stdin_parent_pipe: Option<ChildStdin>,
        #[cfg(windows)]
        job: KillOnCloseJob,
    },
    #[cfg(windows)]
    ScmService(Box<ScmProxyWorker>),
}

impl Drop for SupervisedProxyProcess {
    fn drop(&mut self) {
        match self {
            Self::Inherited {
                child,
                stdin_parent_pipe,
                #[cfg(windows)]
                job,
            } => {
                drop(stdin_parent_pipe.take());
                #[cfg(windows)]
                let _ = job.terminate(1);
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            Self::ScmService(worker) => {
                worker.close_and_stop();
            }
        }
    }
}

impl ProxyProcessSlot {
    /// Creates an empty supervision slot with no configured binary yet.
    pub(crate) const fn empty() -> Self {
        Self {
            spec: None,
            process: None,
            pending_scm_start: None,
            pending_scm_stop: None,
            retry_not_before_s: 0,
        }
    }

    /// Starts `grdr-proxy` or restarts it after exit using backoff bounds from `contracts/limits.toml`.
    pub(crate) fn start_or_supervise(&mut self, state: &DaemonState, now_s: i64) {
        let Some(ref spec) = self.spec else {
            return;
        };
        let (exit_backoff_s, spawn_backoff_s) = restart_backoffs_s();
        if let Some(handle) = self.pending_scm_stop.take() {
            if !handle.is_finished() {
                self.pending_scm_stop = Some(handle);
                return;
            }
            let _ = handle.join();
        }
        if let Some(handle) = self.pending_scm_start.take() {
            if !handle.is_finished() {
                self.pending_scm_start = Some(handle);
                return;
            }
            match handle.join() {
                Ok(Ok(worker)) => {
                    #[cfg(windows)]
                    {
                        self.process = Some(SupervisedProxyProcess::ScmService(Box::new(worker)));
                    }
                    #[cfg(not(windows))]
                    let _ = worker;
                    self.retry_not_before_s = 0;
                    return;
                }
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "failed starting SCM grdr-proxy");
                    clear_supervised_proxy_identity(state);
                    self.retry_not_before_s = now_s.saturating_add(spawn_backoff_s);
                    return;
                }
                Err(_) => {
                    tracing::warn!("SCM grdr-proxy starter thread panicked");
                    clear_supervised_proxy_identity(state);
                    self.retry_not_before_s = now_s.saturating_add(spawn_backoff_s);
                    return;
                }
            }
        }
        if let Some(process) = self.process.as_mut() {
            match process {
                SupervisedProxyProcess::Inherited { child, .. } => match child.try_wait() {
                    Ok(None) => return,
                    Ok(Some(status)) => {
                        tracing::warn!(%status, "grdr-proxy exited; scheduling restart");
                        clear_supervised_proxy_identity(state);
                        self.process = None;
                        self.retry_not_before_s = now_s.saturating_add(exit_backoff_s);
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed checking grdr-proxy status");
                        clear_supervised_proxy_identity(state);
                        self.process = None;
                        self.retry_not_before_s = now_s.saturating_add(exit_backoff_s);
                    }
                },
                #[cfg(windows)]
                SupervisedProxyProcess::ScmService(worker) => {
                    if let Err(err) = worker.tick(state, now_wall()) {
                        tracing::warn!(error = %err, "SCM grdr-proxy faulted; scheduling restart");
                        clear_supervised_proxy_identity(state);
                        self.pending_scm_stop = stop_scm_proxy_off_loop(self.process.take());
                        self.retry_not_before_s = now_s.saturating_add(exit_backoff_s);
                    } else {
                        return;
                    }
                }
            }
        }
        if now_s < self.retry_not_before_s {
            return;
        }
        if use_windows_protected_proxy_scm(spec.protected_profile) {
            clear_supervised_proxy_identity(state);
            let launch_spec = spec.clone();
            let reg_slot = Arc::clone(&state.supervised_proxy);
            match std::thread::Builder::new()
                .name("proxy-scm-start".to_owned())
                .spawn(move || spawn_scm_proxy_worker(&launch_spec, &reg_slot))
            {
                Ok(handle) => {
                    self.pending_scm_start = Some(handle);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed spawning SCM grdr-proxy starter thread");
                    clear_supervised_proxy_identity(state);
                    self.retry_not_before_s = now_s.saturating_add(spawn_backoff_s);
                }
            }
            return;
        }
        let prepared = match prepare_proxy_command(spec) {
            Ok(prepared) => prepared,
            Err(err) => {
                tracing::warn!(error = %err, "failed preparing grdr-proxy launch");
                self.retry_not_before_s = now_s.saturating_add(spawn_backoff_s);
                return;
            }
        };
        match spawn_and_register_proxy_child(prepared, state) {
            Ok(supervised) => {
                self.process = Some(supervised);
                self.retry_not_before_s = 0;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed spawning grdr-proxy");
                self.retry_not_before_s = now_s.saturating_add(spawn_backoff_s);
            }
        }
    }

    /// Stops any supervised `grdr-proxy` child synchronously and clears the registered peer identity.
    pub(crate) fn kill_and_wait(&mut self, state: &DaemonState) {
        clear_supervised_proxy_identity(state);
        if let Some(handle) = self.pending_scm_start.take() {
            let joined = handle.join();
            clear_supervised_proxy_identity(state);
            if let Ok(Ok(mut worker)) = joined {
                worker.close_and_stop();
            }
        }
        if let Some(handle) = self.pending_scm_stop.take() {
            let _ = handle.join();
        }
        drop(self.process.take());
        clear_supervised_proxy_identity(state);
    }
}

/// Stops a faulted SCM proxy on its own thread: the service stop can block for the whole child
/// startup timeout and must not stall the daemon main loop.
#[cfg(windows)]
fn stop_scm_proxy_off_loop(process: Option<SupervisedProxyProcess>) -> Option<JoinHandle<()>> {
    match std::thread::Builder::new()
        .name("proxy-scm-stop".to_owned())
        .spawn(move || drop(process))
    {
        Ok(handle) => Some(handle),
        Err(err) => {
            tracing::warn!(error = %err, "failed spawning SCM grdr-proxy stop thread");
            None
        }
    }
}

fn restart_backoffs_s() -> (i64, i64) {
    grdr_wire::limits::embedded_limits().map_or((i64::MAX, i64::MAX), |limits| {
        (
            i64::try_from(limits.proxy_restart_exit_backoff_s).unwrap_or(i64::MAX),
            i64::try_from(limits.proxy_restart_spawn_backoff_s).unwrap_or(i64::MAX),
        )
    })
}

fn clear_supervised_proxy_identity(state: &DaemonState) {
    if let Ok(mut guard) = state.supervised_proxy.lock() {
        *guard = SupervisedProxyIdentity::Inactive;
    }
}

fn capture_supervised_proxy_identity(child: &mut Child) -> Result<ProcessIdentity, String> {
    let pid = child.id();
    let obs = OsPeerReader
        .read_peer(pid)
        .map_err(|err| format!("read spawned grdr-proxy peer observation failed: {err}"))?;
    if obs.started_at_ticks == 0 {
        return Err(format!(
            "missing start time for spawned grdr-proxy pid {pid}"
        ));
    }
    match child.try_wait() {
        Ok(None) => Ok(ProcessIdentity {
            pid,
            started_at_ticks: obs.started_at_ticks,
        }),
        Ok(Some(status)) => Err(format!("spawned grdr-proxy exited immediately: {status}")),
        Err(err) => Err(format!(
            "failed checking spawned grdr-proxy liveness: {err}"
        )),
    }
}

#[cfg(windows)]
fn assign_proxy_job(job: &KillOnCloseJob, child: &mut Child) -> Result<(), String> {
    use std::os::windows::io::AsHandle as _;

    job.assign(child.as_handle())
        .map_err(|err| format!("assign grdr-proxy to job object failed: {err}"))
}

fn spawn_and_register_proxy_child(
    (binary, mut cmd): (VerifiedBinary, Command),
    state: &DaemonState,
) -> Result<SupervisedProxyProcess, String> {
    #[cfg(windows)]
    let job = KillOnCloseJob::create()
        .map_err(|err| format!("create grdr-proxy job object failed: {err}"))?;
    let mut slot = state
        .supervised_proxy
        .lock()
        .map_err(|_| "supervised proxy state lock poisoned".to_owned())?;
    *slot = SupervisedProxyIdentity::Inactive;
    let mut proc_child = binary.spawn(&mut cmd)?;
    let stdin_parent_pipe = proc_child.stdin.take();
    #[cfg(windows)]
    if let Err(err) = assign_proxy_job(&job, &mut proc_child) {
        *slot = SupervisedProxyIdentity::Inactive;
        drop(slot);
        drop(stdin_parent_pipe);
        let _ = proc_child.kill();
        let _ = proc_child.wait();
        return Err(err);
    }
    let mut child_proc = proc_child;
    let identity_res = capture_supervised_proxy_identity(&mut child_proc);
    let supervised = SupervisedProxyProcess::Inherited {
        child: child_proc,
        stdin_parent_pipe,
        #[cfg(windows)]
        job,
    };
    match identity_res {
        Ok(identity) => {
            *slot = SupervisedProxyIdentity::Running(identity);
            Ok(supervised)
        }
        Err(err) => {
            *slot = SupervisedProxyIdentity::Inactive;
            drop(slot);
            drop(supervised);
            Err(err)
        }
    }
}

fn prepare_proxy_command(spec: &ProxyRestartSpec) -> Result<(VerifiedBinary, Command), String> {
    let binary = verify_binary_ancestors_and_file(&spec.bin_path, spec.protected_profile)?;
    let mut cmd = binary.command()?;
    configure_proxy_command(&mut cmd, spec)?;
    Ok((binary, cmd))
}

fn configure_proxy_command(cmd: &mut Command, spec: &ProxyRestartSpec) -> Result<(), String> {
    cmd.env_clear();
    for (k, v) in minimal_child_env() {
        cmd.env(k, v);
    }
    if spec.protected_profile {
        cmd.arg("--protected");
    } else {
        if let Some(ref decide_ep) = spec.decide_endpoint {
            cmd.args(["--daemon-endpoint", decide_ep]);
        }
        if let Some(ref local_ep) = spec.local_endpoint {
            cmd.args(["--local-endpoint", local_ep]);
        }
        if let Some(ref control_ep) = spec.control_endpoint {
            cmd.args(["--control-endpoint", control_ep]);
        }
        if let Some(http_port) = spec.http_port {
            cmd.args(["--http-port", &http_port.to_string()]);
        }
        if let Some(tunnel_port) = spec.tunnel_port {
            cmd.args(["--tunnel-port", &tunnel_port.to_string()]);
        }
        cmd.args(["--state-dir", &spec.state_dir.display().to_string()]);
    }
    cmd.arg("--exit-with-parent");
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    install_parent_death_signal(cmd)
        .map_err(|err| format!("arm parent-death signal failed: {err}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_restart_backoffs_match_embedded_limits() {
        let limits = grdr_wire::limits::embedded_limits().expect("embedded limits");
        let (exit_s, spawn_s) = restart_backoffs_s();
        assert!(exit_s > 0 && spawn_s > 0);
        assert_eq!(
            exit_s,
            i64::try_from(limits.proxy_restart_exit_backoff_s).unwrap_or(i64::MAX)
        );
        assert_eq!(
            spawn_s,
            i64::try_from(limits.proxy_restart_spawn_backoff_s).unwrap_or(i64::MAX)
        );
    }

    #[test]
    fn prepare_proxy_command_respects_protected_and_non_protected_overrides() {
        let spec_protected = ProxyRestartSpec {
            bin_path: PathBuf::from("grdr-proxy"),
            protected_profile: true,
            decide_endpoint: Some("ep-decide".into()),
            local_endpoint: Some("ep-local".into()),
            control_endpoint: Some("ep-ctrl".into()),
            http_port: Some(19180),
            tunnel_port: Some(19181),
            state_dir: PathBuf::from("/tmp/state"),
        };
        let mut cmd_prot = Command::new(&spec_protected.bin_path);
        configure_proxy_command(&mut cmd_prot, &spec_protected).expect("protected cmd");
        let args_prot: Vec<String> = cmd_prot
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args_prot, vec!["--protected", "--exit-with-parent"]);

        let spec_user = ProxyRestartSpec {
            protected_profile: false,
            ..spec_protected
        };
        let mut cmd_user = Command::new(&spec_user.bin_path);
        configure_proxy_command(&mut cmd_user, &spec_user).expect("user cmd");
        let args_user: Vec<String> = cmd_user
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args_user.windows(2).any(|w| w == ["--http-port", "19180"]));
        assert!(
            args_user
                .windows(2)
                .any(|w| w == ["--tunnel-port", "19181"])
        );
        assert!(
            args_user
                .windows(2)
                .any(|w| w == ["--control-endpoint", "ep-ctrl"])
        );
        assert!(args_user.iter().any(|a| a == "--exit-with-parent"));
    }

    #[test]
    fn kill_and_wait_clears_proxy_identity_set_during_pending_scm_start() {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-proxy-slot-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            dir.join("data"),
            dir.join("data").join("state"),
            grdr_model::InstallProfile::Protected,
        )
        .expect("init DaemonState");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let reg_slot = Arc::clone(&state.supervised_proxy);
        let handle = std::thread::spawn(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            if let Ok(mut guard) = reg_slot.lock() {
                *guard = SupervisedProxyIdentity::Running(ProcessIdentity {
                    pid: 5150,
                    started_at_ticks: 777,
                });
            }
            Err(SupervisorError::ChildError(
                "late launch failure".to_owned(),
            ))
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("starter entered");

        let mut slot = ProxyProcessSlot::empty();
        slot.pending_scm_start = Some(handle);
        release_tx.send(()).expect("release starter");
        slot.kill_and_wait(&state);

        assert_eq!(
            *state.supervised_proxy.lock().expect("proxy lock"),
            SupervisedProxyIdentity::Inactive
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_waits_for_pending_scm_stop_and_kill_joins_it() {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-proxy-stop-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            dir.join("data"),
            dir.join("data").join("state"),
            grdr_model::InstallProfile::Protected,
        )
        .expect("init DaemonState");
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_flag = Arc::clone(&finished);
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let stop_handle = std::thread::spawn(move || {
            let _ = release_rx.recv();
            done_flag.store(true, std::sync::atomic::Ordering::Release);
        });

        let mut slot = ProxyProcessSlot::empty();
        slot.spec = Some(ProxyRestartSpec {
            bin_path: PathBuf::from("grdr-proxy"),
            protected_profile: true,
            decide_endpoint: None,
            local_endpoint: None,
            control_endpoint: None,
            http_port: None,
            tunnel_port: None,
            state_dir: dir.join("data").join("state"),
        });
        slot.pending_scm_stop = Some(stop_handle);
        slot.start_or_supervise(&state, 1);
        assert!(
            slot.pending_scm_start.is_none(),
            "must not launch a new proxy while stop thread is still running"
        );
        assert!(slot.pending_scm_stop.is_some());

        release_tx.send(()).expect("release stop");
        slot.kill_and_wait(&state);
        assert!(
            finished.load(std::sync::atomic::Ordering::Acquire),
            "kill_and_wait must join pending_scm_stop before returning"
        );
        assert!(slot.pending_scm_stop.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
