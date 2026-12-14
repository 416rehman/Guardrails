// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected Windows SCM `grdr-proxy` worker supervision slot and 1-second heartbeat loop.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::supervision::ChildHeartbeatMonitor;
use grdr_wire::messages::HeartbeatFrame;
use jiff::Timestamp;

use crate::runtime_loops::ProxyRestartSpec;
use crate::state::{DaemonState, SupervisedProxyIdentity, now_wall};
use crate::supervisor::child_link::{ChildLink, LinkHealth};
use crate::supervisor::link_fault::LinkFault;
use crate::supervisor::scm_worker::ScmWorkerProcess;
#[cfg(windows)]
use crate::supervisor::scm_worker::{WindowsScmLaunchRequest, launch_scm_worker_channel};
use crate::supervisor::{ChildRole, MemoryRungs, SupervisorError};

/// Live Windows SCM-backed `grdr-proxy` worker with private supervision heartbeat channel.
pub(crate) struct ScmProxyWorker {
    scm: ScmWorkerProcess,
    link: ChildLink,
    monitor: ChildHeartbeatMonitor,
    hard_memory_bytes: u64,
    soft_memory_bytes: u64,
    awaiting_heartbeat: bool,
    hb_seq: u64,
}

impl ScmProxyWorker {
    #[cfg(all(test, windows))]
    pub(crate) fn new_for_test(
        scm: ScmWorkerProcess,
        link: ChildLink,
        monitor: ChildHeartbeatMonitor,
        hard_memory_bytes: u64,
        soft_memory_bytes: u64,
    ) -> Self {
        Self {
            scm,
            link,
            monitor,
            hard_memory_bytes,
            soft_memory_bytes,
            awaiting_heartbeat: false,
            hb_seq: 1,
        }
    }

    /// Steps 1-second heartbeat, RSS rung, and SCM liveness supervision for Protected `grdr-proxy`.
    /// Returns `Err(SupervisorError)` if `grdr-proxy` exited, timed out, or crossed its hard memory rung.
    pub(crate) fn tick(
        &mut self,
        state: &DaemonState,
        now: Timestamp,
    ) -> Result<(), SupervisorError> {
        if let Ok(Some(status)) = self.scm.try_wait() {
            let fault = LinkFault::Exited(status);
            self.link.close(fault);
            return Err(fault.error(ChildRole::Proxy));
        }
        let acked = match self.link.health(Instant::now()) {
            LinkHealth::Faulted(fault) => {
                return Err(proxy_fault_error(fault));
            }
            LinkHealth::Live { acked } => acked,
        };
        if let Some(hb) = acked {
            self.awaiting_heartbeat = false;
            self.monitor.record_heartbeat(now);
            let rss = self
                .scm
                .rss_bytes()
                .unwrap_or(hb.rss_bytes)
                .max(hb.rss_bytes);
            if rss > self.hard_memory_bytes {
                let fault = LinkFault::MemoryLimit("rss-hard-limit");
                self.link.close(fault);
                return Err(SupervisorError::LinkFailed {
                    role: ChildRole::Proxy.name(),
                    reason: format!("proxy-rss-hard-limit:{rss}"),
                });
            }
            if rss > self.soft_memory_bytes {
                tracing::warn!(
                    rss_bytes = rss,
                    soft_bytes = self.soft_memory_bytes,
                    "grdr-proxy RSS crossed soft memory rung"
                );
            }
        } else if self.awaiting_heartbeat {
            let decision = self.monitor.tick_missed_heartbeat(now);
            if decision.should_kill_and_restart {
                self.link.close(LinkFault::Unresponsive);
                return Err(SupervisorError::LinkFailed {
                    role: ChildRole::Proxy.name(),
                    reason: "proxy-unresponsive".to_owned(),
                });
            }
        }
        let epoch = state.inner.lock().map_or(1, |guard| guard.epoch);
        let mono_ms = SystemClock::new()
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        if self.link.queue_heartbeat(HeartbeatFrame {
            seq: self.hb_seq,
            monotonic_ms: mono_ms,
            rss_bytes: 0,
            queue_depth: self.link.pending(),
            epoch,
        }) {
            self.awaiting_heartbeat = true;
            self.hb_seq = self.hb_seq.saturating_add(1);
        }
        Ok(())
    }

    pub(crate) fn close_and_stop(&mut self) {
        self.link.close(LinkFault::Closed);
        if let Err(err) = self.scm.stop_and_wait() {
            tracing::warn!(pid = self.scm.pid(), error = %err, "failed stopping SCM grdr-proxy");
        }
    }
}

fn proxy_fault_error(fault: LinkFault) -> SupervisorError {
    if fault == LinkFault::Unresponsive {
        return SupervisorError::LinkFailed {
            role: ChildRole::Proxy.name(),
            reason: "proxy-unresponsive".to_owned(),
        };
    }
    fault.error(ChildRole::Proxy)
}

/// Returns `true` when `grdr-proxy` is managed through Windows SCM on a Protected install.
#[must_use]
pub(crate) const fn use_windows_protected_proxy_scm(protected_profile: bool) -> bool {
    cfg!(windows) && protected_profile
}

#[cfg(windows)]
pub(crate) fn spawn_scm_proxy_worker(
    spec: &ProxyRestartSpec,
    supervised_proxy: &Arc<Mutex<SupervisedProxyIdentity>>,
) -> Result<ScmProxyWorker, SupervisorError> {
    use grdr_peer_os::{OsPeerReader, PeerReader};
    use grdr_wire::messages::{EndpointServiceKind, HelloFrame};
    use grdr_wire::peer_auth::{Evidence, Refusal, VerifiedPeer};
    use grdr_wire::windows_identity::WindowsServiceRole;

    use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
    use crate::state::ProcessIdentity;
    use crate::supervisor::child_link::LinkBudget;

    let _verified = verify_binary_ancestors_and_file(&spec.bin_path, true)
        .map_err(SupervisorError::ChildError)?;
    let budget = LinkBudget::from_limits()?;
    let memory_rungs = MemoryRungs::for_role(ChildRole::Proxy)?;
    let extra = build_proxy_scm_args(spec);

    let reg_slot = Arc::clone(supervised_proxy);
    let mut accepted = launch_scm_worker_channel(
        WindowsScmLaunchRequest {
            role: WindowsServiceRole::Proxy,
            service_kind: EndpointServiceKind::ProviderProxy,
            role_args: &extra,
            budget: &budget,
            engine_job: None,
        },
        Some(move |peer: &VerifiedPeer, _hello: &HelloFrame| {
            let pid = peer.pid().filter(|p| *p != 0).ok_or_else(|| {
                Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                    detail: "verified proxy pipe peer missing PID".to_owned(),
                })
            })?;
            let started_at_ticks = peer
                .started_at_ticks()
                .filter(|t| *t != 0)
                .ok_or(Refusal::UnauthenticatedPeer(Evidence::StartTimeMissing))?;
            let mut guard = reg_slot.lock().map_err(|_| {
                Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                    detail: "supervised proxy registration lock poisoned".to_owned(),
                })
            })?;
            *guard = SupervisedProxyIdentity::Running(ProcessIdentity {
                pid,
                started_at_ticks,
            });
            Ok(())
        }),
    )?;

    let finish = (|| -> Result<ScmProxyWorker, SupervisorError> {
        accepted
            .channel
            .stream_mut()
            .set_timeouts(budget.frame_io, budget.frame_io)
            .map_err(|e| {
                SupervisorError::ChildError(format!(
                    "configure grdr-proxy pipe timeouts failed: {e}"
                ))
            })?;
        let obs = OsPeerReader
            .read_peer(accepted.scm_process.pid())
            .map_err(|e| {
                SupervisorError::ChildError(format!(
                    "read SCM grdr-proxy peer observation failed: {e}"
                ))
            })?;
        if obs.started_at_ticks == 0
            || obs.started_at_ticks != accepted.scm_process.started_at_100ns()
        {
            return Err(SupervisorError::ChildError(format!(
                "grdr-proxy start-time mismatch for pid {} (pipe={} os={})",
                accepted.scm_process.pid(),
                accepted.scm_process.started_at_100ns(),
                obs.started_at_ticks
            )));
        }
        let link = ChildLink::start(ChildRole::Proxy, accepted.channel, budget)?;
        let now = now_wall();
        let mut monitor = ChildHeartbeatMonitor::new("grdr-proxy", now);
        monitor.mark_running(accepted.scm_process.pid(), now);
        Ok(ScmProxyWorker {
            scm: accepted.scm_process,
            link,
            monitor,
            hard_memory_bytes: memory_rungs.hard_bytes(),
            soft_memory_bytes: memory_rungs.soft_bytes(),
            awaiting_heartbeat: false,
            hb_seq: 1,
        })
    })();
    if finish.is_err()
        && let Ok(mut guard) = supervised_proxy.lock()
    {
        *guard = SupervisedProxyIdentity::Inactive;
    }
    finish
}

#[cfg(not(windows))]
pub(crate) fn spawn_scm_proxy_worker(
    _spec: &ProxyRestartSpec,
    _supervised_proxy: &Arc<Mutex<SupervisedProxyIdentity>>,
) -> Result<ScmProxyWorker, SupervisorError> {
    let _ = (now_wall, ChildRole::Proxy, MemoryRungs::for_role);
    Err(SupervisorError::ChildError(
        "Windows SCM proxy launch unavailable on non-Windows host".to_owned(),
    ))
}

#[cfg(windows)]
fn build_proxy_scm_args(spec: &ProxyRestartSpec) -> Vec<String> {
    let mut args = vec!["--protected".to_owned()];
    if let Some(http_port) = spec.http_port {
        args.push("--http-port".to_owned());
        args.push(http_port.to_string());
    }
    if let Some(tunnel_port) = spec.tunnel_port {
        args.push("--tunnel-port".to_owned());
        args.push(tunnel_port.to_string());
    }
    if let Some(ref ctrl_ep) = spec.control_endpoint {
        args.push("--control-endpoint".to_owned());
        args.push(ctrl_ep.clone());
    }
    args
}
