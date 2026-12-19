// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Cross-platform process abstraction over inherited `std::process::Child` workers and
//! Windows SCM worker services (`ChildRole::Engine`, `ChildRole::Uplink`, `ChildRole::Proxy`).

use std::io;
use std::process::{Child, ExitStatus};

use grdr_os_service::rss::child_process_rss_bytes;
use grdr_wire::frame::{IPC_WIRE_VERSION, embedded_max_frame_bytes};
use grdr_wire::messages::{ChannelProfileKind, HelloFrame};
use grdr_wire::peer_auth::{
    AuthenticatedChannel, ClientIdentityPolicy, FrameStream, OsPeerClaims, Profile, open,
};

#[cfg(windows)]
use crate::supervisor::scm_worker::ScmWorkerProcess;
use crate::supervisor::{ChildRole, SupervisorError};

const MEMORY_HARD_NUMERATOR: u32 = 15;
const MEMORY_RESTART_NUMERATOR: u32 = 13;
const MEMORY_RUNG_DENOMINATOR: u32 = 10;
const MEMORY_MIN_MB: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRungs {
    pub soft_mb: u32,
    pub restart_mb: u32,
    pub hard_mb: u32,
}

/// Underlying OS process handle supervised by [`crate::supervisor::SupervisedChild`].
pub enum SupervisedProcess {
    Inherited(Child),
    #[cfg(windows)]
    ScmService(ScmWorkerProcess),
}

impl MemoryRungs {
    pub fn for_role(role: ChildRole) -> Result<Self, SupervisorError> {
        let cfg = grdr_wire::limits::embedded_limits()
            .map_err(|err| SupervisorError::LimitsUnavailable(err.to_string()))?;
        let soft_mb = match role {
            ChildRole::Engine => cfg.engine_memory_mb,
            ChildRole::Uplink => cfg.uplink_memory_mb,
            #[cfg(windows)]
            ChildRole::Proxy => cfg.proxy_memory_mb,
            ChildRole::Updater => cfg.updater_memory_mb,
        };
        let hard_mb = soft_mb
            .saturating_mul(MEMORY_HARD_NUMERATOR)
            .saturating_add(9)
            .saturating_div(MEMORY_RUNG_DENOMINATOR)
            .max(MEMORY_MIN_MB);
        let restart_mb = if role == ChildRole::Engine {
            soft_mb
                .saturating_mul(MEMORY_RESTART_NUMERATOR)
                .saturating_add(9)
                .saturating_div(MEMORY_RUNG_DENOMINATOR)
                .max(MEMORY_MIN_MB)
        } else {
            hard_mb
        };
        Ok(Self {
            soft_mb,
            restart_mb,
            hard_mb,
        })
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

impl SupervisedProcess {
    #[must_use]
    pub fn id(&self) -> u32 {
        match self {
            Self::Inherited(child) => child.id(),
            #[cfg(windows)]
            Self::ScmService(scm) => scm.pid(),
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Inherited(child) => child.try_wait(),
            #[cfg(windows)]
            Self::ScmService(scm) => scm.try_wait(),
        }
    }

    #[cfg(test)]
    pub fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Inherited(child) => child.kill(),
            #[cfg(windows)]
            Self::ScmService(scm) => scm.stop_and_wait().map(|_| ()),
        }
    }

    #[cfg(test)]
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Inherited(child) => child.wait(),
            #[cfg(windows)]
            Self::ScmService(scm) => scm.stop_and_wait(),
        }
    }

    pub fn kill_and_wait(&mut self) {
        match self {
            Self::Inherited(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            Self::ScmService(scm) => {
                if let Err(err) = scm.stop_and_wait() {
                    tracing::warn!(pid = scm.pid(), error = %err, "failed stopping SCM worker");
                }
            }
        }
    }

    #[must_use]
    pub fn rss_bytes(&mut self) -> Option<u64> {
        match self {
            Self::Inherited(child) => child_process_rss_bytes(child),
            #[cfg(windows)]
            Self::ScmService(scm) => scm.rss_bytes(),
        }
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
