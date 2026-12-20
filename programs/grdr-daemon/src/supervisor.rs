// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Child process supervision (`grdr-engine`, `grdr-uplink`, `grdr-updater`) via OS containment
//! and inherited channels with 1s heartbeats and `1.3x`/`1.5x` OS RSS rungs. Requests travel
//! over each child's [`ChildLink`], so a heartbeat check never waits on a request in flight.

use std::path::PathBuf;
#[cfg(any(not(windows), test))]
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_os_service::ladder::{CrashLoopLadder, HealthTransitionEvent};
#[cfg(not(windows))]
use grdr_os_service::rss::child_process_rss_bytes;
use grdr_os_service::supervision::{ChildHeartbeatMonitor, ChildLifecycle};
use grdr_sandbox_engine::spawn::ContainedProcess;
use grdr_wire::messages::HeartbeatFrame;
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};
use jiff::Timestamp;

use self::bundle_delivery::ResendAction;
use self::child_link::{ChildLink, LinkBudget, LinkHealth};
pub(crate) use self::child_spec::open_child_channel;
pub use self::child_spec::{
    ChildRole, MemoryRungs, RestartSpec, SupervisorError, hard_limit_bytes,
};
use self::link_fault::{CHILD_UNRESPONSIVE, LinkFault};
use crate::ladder_codec::{load_ladder_state, persist_ladder_state};
use crate::uplink_transport::TransportLease;

pub(crate) mod bundle_delivery;
pub(crate) mod child_link;
mod child_spec;
pub(crate) mod link_fault;
pub(crate) mod link_io;
mod spawn_child;

pub struct SupervisedChild {
    pub role: ChildRole,
    pub ladder_path: PathBuf,
    pub child: ContainedProcess,
    #[cfg(windows)]
    _egress_lease: Option<crate::win_egress::ChildEgressLease>,
    link: ChildLink,
    pub monitor: ChildHeartbeatMonitor,
    pub ladder: CrashLoopLadder,
    pub memory_rungs: MemoryRungs,
    pub last_rss_bytes: u64,
    pub unhealthy_reason: Option<String>,
    pub sandbox_partial_reason: Option<String>,
    awaiting_heartbeat: bool,
    /// The policy epoch in the child's newest heartbeat reply.
    acked_epoch: Option<u64>,
    crash_epochs_s: Vec<i64>,
    pub(crate) uplink_origin: Option<crate::uplink_transport::UplinkOrigin>,
    pub(crate) transport_lease: Arc<Mutex<TransportLease>>,
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

impl SupervisedChild {
    pub fn spawn(spec: &RestartSpec, now: Timestamp) -> Result<Self, SupervisorError> {
        let spawned = spawn_child::spawn_platform_child(spec)?;
        let mut child = spawned.process;
        let sandbox_partial_reason = spawned.sandbox_partial_reason;
        #[cfg(windows)]
        let egress_lease = spawned.egress_lease;
        let Some((child_stdout, child_stdin)) = child.stdout.take().zip(child.stdin.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SupervisorError::ChildError(
                "missing child stdio pipes".to_string(),
            ));
        };
        let budget = match LinkBudget::from_limits() {
            Ok(budget) => budget,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };
        let stream = ProtoIpcStream::with_timeouts(
            DuplexPipe::new(child_stdout, child_stdin),
            budget.startup_handshake,
            budget.startup_handshake,
        );
        let mut channel = match open_child_channel(spec.role, stream) {
            Ok(channel) => channel,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };
        if let Err(err) = channel
            .stream_mut()
            .set_timeouts(budget.frame_io, budget.frame_io)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SupervisorError::ChildError(format!(
                "configure child stream timeouts: {err}"
            )));
        }
        let mut supervised = Self::from_contained_channel(spec, child, channel, budget, now)?;
        supervised.sandbox_partial_reason = sandbox_partial_reason;
        #[cfg(windows)]
        {
            supervised._egress_lease = egress_lease;
        }
        Ok(supervised)
    }

    /// Supervises `child`, whose requests travel over the already opened `channel`.
    #[cfg(any(not(windows), test))]
    pub(crate) fn from_channel<S>(
        spec: &RestartSpec,
        child: Child,
        channel: AuthenticatedChannel<S>,
        budget: LinkBudget,
        now: Timestamp,
    ) -> Result<Self, SupervisorError>
    where
        S: FrameStream + Send + 'static,
    {
        Self::from_contained_channel(
            spec,
            ContainedProcess::from_std_child(child),
            channel,
            budget,
            now,
        )
    }

    fn from_contained_channel<S>(
        spec: &RestartSpec,
        mut child: ContainedProcess,
        channel: AuthenticatedChannel<S>,
        budget: LinkBudget,
        now: Timestamp,
    ) -> Result<Self, SupervisorError>
    where
        S: FrameStream + Send + 'static,
    {
        let link = match ChildLink::start(spec.role, channel, budget) {
            Ok(link) => link,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };
        let mut monitor = ChildHeartbeatMonitor::new(spec.role.name(), now);
        monitor.mark_running(child.id(), now);
        let (ladder, crash_epochs_s) = load_ladder_state(&spec.ladder_path, now);
        Ok(Self {
            role: spec.role,
            ladder_path: spec.ladder_path.clone(),
            child,
            #[cfg(windows)]
            _egress_lease: None,
            link,
            monitor,
            ladder,
            memory_rungs: MemoryRungs::for_role(spec.role),
            last_rss_bytes: 0,
            unhealthy_reason: None,
            sandbox_partial_reason: None,
            awaiting_heartbeat: false,
            acked_epoch: None,
            crash_epochs_s,
            uplink_origin: spec.uplink_origin.clone(),
            transport_lease: Arc::new(Mutex::new(TransportLease::default())),
        })
    }

    /// The request channel to this child, which callers clone to send without holding its slot.
    #[must_use]
    pub(crate) const fn link(&self) -> &ChildLink {
        &self.link
    }

    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.unhealthy_reason.is_none()
            && matches!(self.monitor.lifecycle(), ChildLifecycle::Running { .. })
    }

    /// One supervision tick. Reads the link's status, records the last heartbeat reply or a miss,
    /// enforces the memory rungs from the OS reading, and queues the next heartbeat. Never waits
    /// on the child.
    pub fn heartbeat_tick(&mut self, seq: u64, mono_ms: u64, epoch: u64, now: Timestamp) -> bool {
        if let Ok(Some(status)) = self.child.try_wait() {
            let exited = LinkFault::Exited(status);
            self.unhealthy_reason = Some(exited.reason(self.role));
            self.link.close(exited);
            return false;
        }
        let acked = match self.link.health(Instant::now()) {
            LinkHealth::Faulted(fault) => {
                self.unhealthy_reason = Some(fault.reason(self.role));
                self.kill_and_wait();
                return false;
            }
            LinkHealth::Live { acked } => acked,
        };
        let reported_rss = acked.as_ref().map(|hb| hb.rss_bytes);
        if let Some(hb) = &acked {
            self.acked_epoch = Some(hb.epoch);
        }
        let alive = match acked {
            Some(_) => {
                self.awaiting_heartbeat = false;
                self.monitor.record_heartbeat(now);
                let _ = self.ladder.tick_stability(now);
                true
            }
            None if self.awaiting_heartbeat => self.record_missed_heartbeat(now),
            None => true,
        };
        if !alive {
            return false;
        }
        #[cfg(windows)]
        let kernel_rss =
            grdr_os_service::rss::process_handle_rss_bytes(self.child.process_handle());
        #[cfg(not(windows))]
        let kernel_rss = self
            .child
            .as_std_child_mut()
            .and_then(child_process_rss_bytes);
        self.last_rss_bytes = match kernel_rss {
            Some(kernel_bytes) => kernel_bytes.max(reported_rss.unwrap_or(0)),
            None => reported_rss.unwrap_or(self.last_rss_bytes),
        };
        if !self.check_rss_rungs_and_enforce() {
            return false;
        }
        if self.link.queue_heartbeat(HeartbeatFrame {
            seq,
            monotonic_ms: mono_ms,
            rss_bytes: 0,
            queue_depth: self.link.pending(),
            epoch,
        }) {
            self.awaiting_heartbeat = true;
        }
        true
    }

    /// Whether the engine lacks the bundle for the daemon's `epoch` and must be sent it again.
    #[must_use]
    pub(crate) fn owes_bundle(&self, epoch: u64) -> bool {
        self.link.bundle().missing(epoch, self.acked_epoch)
    }

    /// What supervision should do for an engine child whose trust keys, bundle, or snapshot are
    /// behind `epoch`.
    #[must_use]
    pub(crate) fn resend_action(&self, epoch: u64, now: Instant) -> ResendAction {
        self.link
            .bundle()
            .resend_action(epoch, self.acked_epoch, now)
    }

    /// The policy epoch the engine last reported in a heartbeat.
    #[must_use]
    pub(crate) const fn acked_epoch(&self) -> Option<u64> {
        self.acked_epoch
    }

    pub fn kill_and_wait(&mut self) {
        self.link.close(LinkFault::Closed);
        if let Err(err) = self.child.kill() {
            let still_running = self.child.try_wait().ok().flatten().is_none();
            if still_running {
                tracing::warn!(role = self.role.name(), error = %err, "failed to kill child");
            }
        }
        if let Err(err) = self.child.wait() {
            tracing::warn!(role = self.role.name(), error = %err, "failed waiting on child exit");
        }
    }

    pub fn record_crash_event(
        &mut self,
        now: Timestamp,
        active_digests: &[String],
    ) -> HealthTransitionEvent {
        self.crash_epochs_s.push(now.as_second());
        if self.crash_epochs_s.len() > 32 {
            let excess = self.crash_epochs_s.len().saturating_sub(32);
            self.crash_epochs_s.drain(..excess);
        }
        let ev = self.ladder.record_engine_crash(now, active_digests);
        if let Err(err) =
            persist_ladder_state(&self.ladder_path, &self.ladder, &self.crash_epochs_s)
        {
            tracing::warn!(error = %err, "failed persisting crash ladder state");
        }
        ev
    }

    fn record_missed_heartbeat(&mut self, now: Timestamp) -> bool {
        let decision = self.monitor.tick_missed_heartbeat(now);
        if decision.should_kill_and_restart {
            self.unhealthy_reason = Some(
                decision
                    .health_condition
                    .unwrap_or(CHILD_UNRESPONSIVE)
                    .to_string(),
            );
            self.link.close(LinkFault::Unresponsive);
            self.kill_and_wait();
            return false;
        }
        true
    }

    fn check_rss_rungs_and_enforce(&mut self) -> bool {
        let hard_bytes = self.memory_rungs.hard_bytes();
        let restart_bytes = self.memory_rungs.restart_bytes();
        let soft_bytes = self.memory_rungs.soft_bytes();
        let rung = if self.last_rss_bytes > hard_bytes {
            Some("rss-hard-limit")
        } else if self.role == ChildRole::Engine && self.last_rss_bytes > restart_bytes {
            Some("rss-soft-restart-1.3x")
        } else {
            None
        };
        if let Some(rung) = rung {
            let fault = LinkFault::MemoryLimit(rung);
            self.unhealthy_reason = Some(fault.reason(self.role));
            self.link.close(fault);
            self.kill_and_wait();
            return false;
        }
        if self.last_rss_bytes > soft_bytes {
            tracing::warn!(
                role = self.role.name(),
                rss_bytes = self.last_rss_bytes,
                soft_bytes,
                "child RSS crossed soft memory rung"
            );
        }
        true
    }
}
