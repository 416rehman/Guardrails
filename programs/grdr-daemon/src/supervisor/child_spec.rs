// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Types, memory rungs, restart specs, and handshake opening for supervised daemon children.

use std::path::PathBuf;
#[cfg(windows)]
use std::sync::Arc;

use grdr_wire::frame::{IPC_WIRE_VERSION, embedded_max_frame_bytes};
use grdr_wire::messages::{ChannelProfileKind, EndpointServiceKind, HelloFrame};
use grdr_wire::peer_auth::{
    AuthenticatedChannel, ClientIdentityPolicy, Evidence, FrameStream, OsPeerClaims, Profile,
    Refusal, open,
};
use thiserror::Error;

const MIB_BYTES: u64 = 1024 * 1024;
const HANDSHAKE_ERROR_MAX_BYTES: usize = 512;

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
    #[cfg(windows)]
    pub(crate) windows_egress: Option<Arc<crate::win_egress::DaemonWfpEgress>>,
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

/// Computes the 1.5x hard memory rung in bytes (minimum 16 MiB) for a soft budget in MiB.
#[cfg(windows)]
#[must_use]
pub const fn hard_limit_bytes(soft_mb: u32) -> u64 {
    let hard_mb = soft_mb
        .saturating_mul(15)
        .saturating_add(9)
        .saturating_div(10);
    let clamped = if hard_mb < 16 { 16 } else { hard_mb };
    (clamped as u64).saturating_mul(MIB_BYTES)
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
        (self.soft_mb as u64).saturating_mul(MIB_BYTES)
    }

    #[must_use]
    pub const fn restart_bytes(self) -> u64 {
        (self.restart_mb as u64).saturating_mul(MIB_BYTES)
    }

    #[must_use]
    pub const fn hard_bytes(self) -> u64 {
        (self.hard_mb as u64).saturating_mul(MIB_BYTES)
    }
}

fn scrub_handshake_detail(detail: &str) -> String {
    let scrubbed = crate::p8_scrub::scrub_p8_text_capped(detail, HANDSHAKE_ERROR_MAX_BYTES);
    grdr_model::sanitize_log_fragment(&scrubbed, HANDSHAKE_ERROR_MAX_BYTES)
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
        let summary = match &err {
            Refusal::ProtocolRejected(Evidence::FrameError { detail }) => {
                scrub_handshake_detail(detail)
            }
            _ => err.to_string(),
        };
        SupervisorError::ChildError(format!("handshake with {} failed: {summary}", role.name()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_handshake_detail_caps_single_word_strips_bidi_and_keeps_hresult() {
        let msg = "GRDR-UPDATER-0021: [GRDR-UPDATER-0021] the hardware key store holding the journal key did not answer; the updater tries again on its next start: open the journal key store: GRDR-ID-0021: backend WindowsCngTpm unavailable: NCryptOpenStorageProvider unavailable (HRESULT 0x80090030)";
        assert_eq!(scrub_handshake_detail(msg), msg);

        let dirty = "refused \x1b[31mboom\u{202E}\nbad";
        let cleaned = scrub_handshake_detail(dirty);
        assert!(!cleaned.contains('\x1b'), "{cleaned:?}");
        assert!(!cleaned.contains('\u{202E}'), "{cleaned:?}");
        assert!(!cleaned.contains('\n'), "{cleaned:?}");

        let giant_word = "x".repeat(2_000);
        let capped = scrub_handshake_detail(&giant_word);
        assert!(
            capped.len() <= HANDSHAKE_ERROR_MAX_BYTES.saturating_add(3),
            "len={}",
            capped.len()
        );
        assert!(capped.ends_with("..."), "{capped}");
    }
}
