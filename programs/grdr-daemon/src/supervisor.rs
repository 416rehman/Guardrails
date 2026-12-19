// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Child process supervision (`grdr-engine`, `grdr-uplink`, `grdr-updater`) via OS containment
//! and inherited channels with 1s heartbeats and `1.3x`/`1.5x` OS RSS rungs. Requests travel
//! over each child's [`ChildLink`], so a heartbeat check never waits on a request in flight.

use std::path::PathBuf;
#[cfg(test)]
use std::process::Child;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_os_service::ladder::{CrashLoopLadder, HealthTransitionEvent};
use grdr_os_service::rss::child_process_rss_bytes;
#[cfg(windows)]
use grdr_os_service::rss::windows_handle_rss_bytes;
use grdr_os_service::supervision::{ChildHeartbeatMonitor, ChildLifecycle};
use grdr_sandbox_engine::spawn::{
    ContainedChild, ContainedLaunch, ContainedStdio, ENGINE_SANDBOX_PARTIAL,
};
use grdr_wire::frame::{IPC_WIRE_VERSION, embedded_max_frame_bytes};
use grdr_wire::messages::{ChannelProfileKind, EndpointServiceKind, HeartbeatFrame, HelloFrame};
use grdr_wire::peer_auth::{
    AuthenticatedChannel, ClientIdentityPolicy, FrameStream, OsPeerClaims, Profile, open,
};
use jiff::Timestamp;
use thiserror::Error;

use self::bundle_delivery::ResendAction;
use self::child_link::{ChildLink, LinkBudget, LinkHealth};
use self::link_fault::{CHILD_UNRESPONSIVE, LinkFault};
use crate::child_loop::{ChildLaunchSpec, PreparedChild, build_child_command};
use crate::ladder_codec::{load_ladder_state, persist_ladder_state};
use crate::uplink_transport::TransportLease;

pub(crate) mod bundle_delivery;
pub(crate) mod child_link;
pub(crate) mod link_fault;
pub(crate) mod link_io;
#[cfg(windows)]
pub(crate) mod windows_engine_service;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SupervisorError {
    #[error("GRDR-DAEM-0005: supervised child lifecycle error: {0}")]
    ChildError(String),
    #[error("GRDR-DAEM-0013: {role} is busy; the request was refused before it was sent")]
    Overloaded { role: &'static str },
    #[error("GRDR-DAEM-0014: {role} request channel failed: {reason}")]
    LinkFailed { role: &'static str, reason: String },
    #[error("GRDR-DAEM-0016: helper request limits are unavailable: {0}")]
    LimitsUnavailable(String),
    #[error(
        "GRDR-DAEM-0018: the request to {role} is larger than one message may be ({detail}); it is refused whole, never shortened"
    )]
    TooLarge { role: &'static str, detail: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildRole {
    Engine,
    Uplink,
    Updater,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRungs {
    pub soft_mb: u32,
    pub restart_mb: u32,
    pub hard_mb: u32,
}

#[derive(Clone, Debug)]
pub struct RestartSpec {
    pub role: ChildRole,
    pub bin_path: PathBuf,
    pub extra_args: Vec<String>,
    pub work_dir: PathBuf,
    pub ladder_path: PathBuf,
    pub protected_profile: bool,
    /// Programs the child starts itself; a contained child may run them from their folders.
    pub helper_bins: Vec<PathBuf>,
    pub(crate) uplink_origin: Option<crate::uplink_transport::UplinkOrigin>,
}

enum SupervisedProcess {
    Spawned(ContainedChild),
    #[cfg(windows)]
    WindowsService(windows_engine_service::WindowsServiceEngineHandle),
}

pub struct SupervisedChild {
    pub role: ChildRole,
    pub ladder_path: PathBuf,
    process: SupervisedProcess,
    link: ChildLink,
    pub monitor: ChildHeartbeatMonitor,
    pub ladder: CrashLoopLadder,
    pub memory_rungs: MemoryRungs,
    pub last_rss_bytes: u64,
    pub unhealthy_reason: Option<String>,
    pub sandbox_partial_reason: Option<String>,
    /// The engine's containment, held for as long as the process runs: on Windows dropping it
    /// closes the job object and stops the process.
    containment: Option<ContainedLaunch>,
    awaiting_heartbeat: bool,
    /// The policy epoch in the child's newest heartbeat reply.
    acked_epoch: Option<u64>,
    crash_epochs_s: Vec<i64>,
    pub(crate) uplink_origin: Option<crate::uplink_transport::UplinkOrigin>,
    pub(crate) transport_lease: Arc<Mutex<TransportLease>>,
}

impl ChildRole {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Engine => "grdr-engine",
            Self::Uplink => "grdr-uplink",
            Self::Updater => "grdr-updater",
        }
    }

    /// The short name used in health reasons such as `engine-stream-desync`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::Uplink => "uplink",
            Self::Updater => "updater",
        }
    }

    #[must_use]
    pub const fn service_kind(self) -> EndpointServiceKind {
        match self {
            Self::Engine => EndpointServiceKind::ProviderEngine,
            Self::Uplink => EndpointServiceKind::ProviderUplink,
            Self::Updater => EndpointServiceKind::ProviderUpdater,
        }
    }
}

impl MemoryRungs {
    #[must_use]
    pub fn for_role(role: ChildRole) -> Self {
        let soft_mb = match grdr_wire::limits::embedded_limits() {
            Ok(cfg) => match role {
                ChildRole::Engine => cfg.engine_memory_mb,
                ChildRole::Uplink => cfg.uplink_memory_mb,
                ChildRole::Updater => cfg.updater_memory_mb,
            },
            Err(_) => 32,
        };
        let hard_mb = soft_mb
            .saturating_mul(15)
            .saturating_add(9)
            .saturating_div(10)
            .max(16);
        let restart_mb = if role == ChildRole::Engine {
            soft_mb
                .saturating_mul(13)
                .saturating_add(9)
                .saturating_div(10)
                .max(16)
        } else {
            hard_mb
        };
        Self {
            soft_mb,
            restart_mb,
            hard_mb,
        }
    }

    #[must_use]
    pub const fn soft_bytes(self) -> u64 {
        (self.soft_mb as u64).saturating_mul(1024 * 1024)
    }

    #[must_use]
    pub const fn restart_bytes(self) -> u64 {
        (self.restart_mb as u64).saturating_mul(1024 * 1024)
    }

    #[must_use]
    pub const fn hard_bytes(self) -> u64 {
        (self.hard_mb as u64).saturating_mul(1024 * 1024)
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

impl SupervisedChild {
    pub fn spawn(spec: &RestartSpec, now: Timestamp) -> Result<Self, SupervisorError> {
        #[cfg(windows)]
        if windows_engine_service::is_installed_protected_service(spec) {
            return windows_engine_service::start_windows_engine_service(spec, now);
        }

        let PreparedChild { launch, binary } = build_child_command(spec)?;
        let (mut child, containment) = match launch {
            ChildLaunchSpec::Contained(cmd) => {
                let (child, launch) = binary
                    .spawn_contained(*cmd, ContainedStdio::piped_inherit_stderr())
                    .map_err(|err| {
                        SupervisorError::ChildError(format!("{}: {err}", spec.role.name()))
                    })?;
                (child, Some(launch))
            }
            ChildLaunchSpec::Raw(mut command) => {
                command.stdin(Stdio::piped()).stdout(Stdio::piped());
                let child = binary.spawn(&mut command).map_err(|err| {
                    SupervisorError::ChildError(format!("{}: {err}", spec.role.name()))
                })?;
                (ContainedChild::from_std(child), None)
            }
        };
        drop(binary);
        let pipes = child.take_stdout().zip(child.take_stdin());
        let Some((child_stdout, child_stdin)) = pipes else {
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
        supervised.sandbox_partial_reason = containment
            .as_ref()
            .and_then(|launch| launch.sandbox_report.partial_reason.as_deref())
            .map(|reason| format!("{ENGINE_SANDBOX_PARTIAL}: {reason}"));
        supervised.containment = containment;
        Ok(supervised)
    }

    #[cfg(windows)]
    pub(crate) fn from_windows_service<S>(
        spec: &RestartSpec,
        handle: windows_engine_service::WindowsServiceEngineHandle,
        channel: AuthenticatedChannel<S>,
        budget: LinkBudget,
        now: Timestamp,
        sandbox_partial_reason: Option<String>,
    ) -> Result<Self, SupervisorError>
    where
        S: FrameStream + Send + 'static,
    {
        let link = match ChildLink::start(spec.role, channel, budget) {
            Ok(link) => link,
            Err(err) => {
                handle.stop_and_wait();
                return Err(err);
            }
        };
        let mut monitor = ChildHeartbeatMonitor::new(spec.role.name(), now);
        monitor.mark_running(handle.pid(), now);
        let (ladder, crash_epochs_s) = load_ladder_state(&spec.ladder_path, now);
        Ok(Self {
            role: spec.role,
            ladder_path: spec.ladder_path.clone(),
            process: SupervisedProcess::WindowsService(handle),
            link,
            monitor,
            ladder,
            memory_rungs: MemoryRungs::for_role(spec.role),
            last_rss_bytes: 0,
            unhealthy_reason: None,
            sandbox_partial_reason,
            containment: None,
            awaiting_heartbeat: false,
            acked_epoch: None,
            crash_epochs_s,
            uplink_origin: spec.uplink_origin.clone(),
            transport_lease: Arc::new(Mutex::new(TransportLease::default())),
        })
    }

    #[cfg(test)]
    pub(crate) fn pid(&self) -> u32 {
        match &self.process {
            SupervisedProcess::Spawned(child) => child.id(),
            #[cfg(windows)]
            SupervisedProcess::WindowsService(handle) => handle.pid(),
        }
    }

    #[cfg(test)]
    pub(crate) fn spawned_child_mut(&mut self) -> Option<&mut Child> {
        match &mut self.process {
            SupervisedProcess::Spawned(child) => child.std_child_mut(),
            #[cfg(windows)]
            SupervisedProcess::WindowsService(_) => None,
        }
    }

    /// Supervises `child`, whose requests travel over the already opened `channel`.
    #[cfg(test)]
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
        Self::from_contained_channel(spec, ContainedChild::from_std(child), channel, budget, now)
    }

    /// Supervises a contained or standard `child`, whose requests travel over `channel`.
    pub(crate) fn from_contained_channel<S>(
        spec: &RestartSpec,
        mut child: ContainedChild,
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
            process: SupervisedProcess::Spawned(child),
            link,
            monitor,
            ladder,
            memory_rungs: MemoryRungs::for_role(spec.role),
            last_rss_bytes: 0,
            unhealthy_reason: None,
            sandbox_partial_reason: None,
            containment: None,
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
        match &mut self.process {
            SupervisedProcess::Spawned(child) => {
                if let Ok(Some(status)) = child.try_wait() {
                    let exited = LinkFault::Exited(status);
                    self.unhealthy_reason = Some(exited.reason(self.role));
                    self.link.close(exited);
                    return false;
                }
            }
            #[cfg(windows)]
            SupervisedProcess::WindowsService(handle) => {
                if let Some(exited) = handle.check_exited() {
                    self.unhealthy_reason = Some(exited.reason(self.role));
                    self.link.close(exited);
                    return false;
                }
            }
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
        self.last_rss_bytes = match &mut self.process {
            SupervisedProcess::Spawned(child) => {
                let kernel_bytes = if let Some(std_child) = child.std_child_mut() {
                    child_process_rss_bytes(std_child)
                } else {
                    #[cfg(windows)]
                    {
                        child
                            .windows_process_handle()
                            .and_then(windows_handle_rss_bytes)
                    }
                    #[cfg(not(windows))]
                    {
                        None
                    }
                };
                match kernel_bytes {
                    Some(kernel_bytes) => kernel_bytes.max(reported_rss.unwrap_or(0)),
                    None => reported_rss.unwrap_or(self.last_rss_bytes),
                }
            }
            #[cfg(windows)]
            SupervisedProcess::WindowsService(_) => reported_rss.unwrap_or(self.last_rss_bytes),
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
        match &mut self.process {
            SupervisedProcess::Spawned(child) => {
                if let Err(err) = child.kill() {
                    let still_running = child.try_wait().ok().flatten().is_none();
                    if still_running {
                        tracing::warn!(role = self.role.name(), error = %err, "failed to kill child");
                    }
                }
                if let Err(err) = child.wait() {
                    tracing::warn!(role = self.role.name(), error = %err, "failed waiting on child exit");
                }
            }
            #[cfg(windows)]
            SupervisedProcess::WindowsService(handle) => handle.stop_and_wait(),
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

pub(crate) fn open_child_channel<S: FrameStream>(
    role: ChildRole,
    stream: S,
) -> Result<AuthenticatedChannel<S>, SupervisorError> {
    let max_bytes = embedded_max_frame_bytes()
        .map_err(|e| SupervisorError::ChildError(format!("embedded limits failed: {e}")))?;
    let mut nonce = [0u8; 32];
    grdr_wire::fill_random_bytes(&mut nonce)
        .map_err(|err| SupervisorError::ChildError(format!("child nonce RNG: {err}")))?;
    open(
        stream,
        &OsPeerClaims::Inherited,
        0,
        &ClientIdentityPolicy {
            profile: Profile::Inherited,
            allowed_server_uids: vec![],
            expected_windows_sids: vec![],
            minimum_integrity_rid: 0,
            require_start_time_before_connect: false,
            require_kernel_peer_token: false,
        },
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: role.service_kind() as i32,
            profile: ChannelProfileKind::Inherited as i32,
            client_nonce: nonce.to_vec(),
            pid: std::process::id(),
            capabilities: vec![role.name().to_string()],
        },
        max_bytes,
    )
    .map(|(channel, _ready)| channel)
    .map_err(|err| {
        SupervisorError::ChildError(format!("handshake with {} failed: {err}", role.name()))
    })
}
