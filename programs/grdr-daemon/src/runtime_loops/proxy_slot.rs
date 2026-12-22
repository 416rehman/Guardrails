// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Supervised `grdr-proxy` lifecycle slot, OS parent-death binding, and limits-driven restart backoff.

use std::fs::File;
use std::path::PathBuf;
#[cfg(any(not(windows), test))]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::Arc;

#[cfg(any(not(windows), test))]
use grdr_peer_os::unix_parent_death::install_parent_death_signal;
use grdr_peer_os::{OsPeerReader, PeerReader};
use grdr_sandbox_engine::spawn::ContainedProcess;

#[cfg(any(not(windows), test))]
use crate::child_loop::minimal_child_env;
#[cfg(not(windows))]
use crate::child_loop::pinned_binary::{VerifiedBinary, verify_binary_ancestors_and_file};
use crate::state::{DaemonState, ProcessIdentity, SupervisedProxyIdentity};

/// Supervised `grdr-proxy` process slot owned by the daemon main loop.
pub(crate) struct ProxyProcessSlot {
    pub(crate) spec: Option<ProxyRestartSpec>,
    process: Option<SupervisedProxyProcess>,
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
    #[cfg(windows)]
    pub(crate) windows_egress: Option<Arc<crate::win_egress::DaemonWfpEgress>>,
}

struct SupervisedProxyProcess {
    child: ContainedProcess,
    // Closing this pipe wakes `grdr-proxy --exit-with-parent` if daemon drops or exits without Job/PDEATHSIG.
    stdin_parent_pipe: Option<File>,
    #[cfg(windows)]
    _egress_lease: Option<crate::win_egress::ChildEgressLease>,
}

impl Drop for SupervisedProxyProcess {
    fn drop(&mut self) {
        drop(self.stdin_parent_pipe.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl ProxyProcessSlot {
    /// Creates an empty supervision slot with no configured binary yet.
    pub(crate) const fn empty() -> Self {
        Self {
            spec: None,
            process: None,
            retry_not_before_s: 0,
        }
    }

    /// Starts `grdr-proxy` or restarts it after exit using backoff bounds from `contracts/limits.toml`.
    pub(crate) fn start_or_supervise(&mut self, state: &DaemonState, now_s: i64) {
        let Some(ref spec) = self.spec else {
            return;
        };
        let (exit_backoff_s, spawn_backoff_s) = restart_backoffs_s();
        if let Some(process) = self.process.as_mut() {
            match process.child.try_wait() {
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
            }
        }
        if now_s < self.retry_not_before_s {
            return;
        }
        #[cfg(windows)]
        let spawned = spawn_and_register_proxy_windows(spec, state);
        #[cfg(not(windows))]
        let spawned = prepare_proxy_command(spec)
            .and_then(|prepared| spawn_and_register_proxy_child(prepared, state));
        match spawned {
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
        drop(self.process.take());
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

fn capture_supervised_proxy_identity(
    child: &mut ContainedProcess,
) -> Result<ProcessIdentity, String> {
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
fn proxy_memory_hard_bytes() -> u64 {
    let soft_mb = grdr_wire::limits::embedded_limits().map_or(32, |cfg| cfg.proxy_memory_mb);
    crate::supervisor::hard_limit_bytes(soft_mb)
}

#[cfg(windows)]
fn spawn_and_register_proxy_windows(
    spec: &ProxyRestartSpec,
    state: &DaemonState,
) -> Result<SupervisedProxyProcess, String> {
    let sandbox = crate::win_egress::daemon_worker_sandbox_spec(
        "daemon-proxy",
        spec.state_dir.is_dir().then(|| spec.state_dir.clone()),
        proxy_memory_hard_bytes(),
        1,
        grdr_sandbox_engine::policy::PrivilegePolicy::DropAll,
        false,
    );
    let args = proxy_args(spec);
    let mut slot = state
        .supervised_proxy
        .lock()
        .map_err(|_| "supervised proxy state lock poisoned".to_owned())?;
    *slot = SupervisedProxyIdentity::Inactive;
    let mut spawned = crate::win_egress::spawn_windows_child(
        grdr_wire::windows_identity::WindowsChildRole::Proxy,
        &spec.bin_path,
        &args,
        spec.protected_profile,
        false,
        &sandbox,
        spec.windows_egress.as_ref(),
    )?;
    let stdin_parent_pipe = spawned.process.stdin.take();
    let mut supervised = SupervisedProxyProcess {
        child: spawned.process,
        stdin_parent_pipe,
        _egress_lease: spawned.egress_lease,
    };
    match capture_supervised_proxy_identity(&mut supervised.child) {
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

#[cfg(not(windows))]
fn spawn_and_register_proxy_child(
    (binary, mut cmd): (VerifiedBinary, Command),
    state: &DaemonState,
) -> Result<SupervisedProxyProcess, String> {
    let mut slot = state
        .supervised_proxy
        .lock()
        .map_err(|_| "supervised proxy state lock poisoned".to_owned())?;
    *slot = SupervisedProxyIdentity::Inactive;
    let mut proc_child = binary.spawn(&mut cmd)?;
    let stdin_parent_pipe = proc_child
        .stdin
        .take()
        .map(|pipe| File::from(std::os::fd::OwnedFd::from(pipe)));
    let mut supervised = SupervisedProxyProcess {
        child: ContainedProcess::from_std_child(proc_child),
        stdin_parent_pipe,
    };
    match capture_supervised_proxy_identity(&mut supervised.child) {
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

#[cfg(not(windows))]
fn prepare_proxy_command(spec: &ProxyRestartSpec) -> Result<(VerifiedBinary, Command), String> {
    let binary = verify_binary_ancestors_and_file(&spec.bin_path, spec.protected_profile)?;
    let mut cmd = binary.command()?;
    configure_proxy_command(&mut cmd, spec)?;
    Ok((binary, cmd))
}

fn proxy_args(spec: &ProxyRestartSpec) -> Vec<String> {
    let mut args = Vec::new();
    if spec.protected_profile {
        args.push("--protected".to_owned());
    } else {
        if let Some(ref decide_ep) = spec.decide_endpoint {
            args.push("--daemon-endpoint".to_owned());
            args.push(decide_ep.clone());
        }
        if let Some(ref local_ep) = spec.local_endpoint {
            args.push("--local-endpoint".to_owned());
            args.push(local_ep.clone());
        }
        if let Some(ref control_ep) = spec.control_endpoint {
            args.push("--control-endpoint".to_owned());
            args.push(control_ep.clone());
        }
        if let Some(http_port) = spec.http_port {
            args.push("--http-port".to_owned());
            args.push(http_port.to_string());
        }
        if let Some(tunnel_port) = spec.tunnel_port {
            args.push("--tunnel-port".to_owned());
            args.push(tunnel_port.to_string());
        }
        args.push("--state-dir".to_owned());
        args.push(spec.state_dir.display().to_string());
    }
    args.push("--exit-with-parent".to_owned());
    args
}

#[cfg(any(not(windows), test))]
fn configure_proxy_command(cmd: &mut Command, spec: &ProxyRestartSpec) -> Result<(), String> {
    cmd.env_clear();
    for (k, v) in minimal_child_env() {
        cmd.env(k, v);
    }
    cmd.args(proxy_args(spec));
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
            #[cfg(windows)]
            windows_egress: None,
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
}
