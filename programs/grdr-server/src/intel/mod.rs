// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The threat intelligence mirror: fetches the declared public feeds on a schedule, normalises
//! them with `grdr-intel`, and publishes each to this deployment's devices as a deployment-signed
//! organisation intel pack (`design/14` section 8).

mod collect;
mod export;
mod feeds;
mod fetch;
mod pack;
mod refresh;
mod status;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use grdr_model::CodedError;
use grdr_schema::limits::IntelLimits;
use tracing::{info, warn};

use crate::store::{AppState, OutboxMode};

use self::feeds::MirrorConfig;
use self::fetch::HttpTransport;
use self::refresh::Mirror;

pub(crate) const CODE_INTEL_FETCH_FAILED: &str = "GRDR-INTEL-0009";
pub(crate) const CODE_INTEL_FEED_INVALID: &str = "GRDR-INTEL-0010";
pub(crate) const CODE_INTEL_PUBLISH_FAILED: &str = "GRDR-INTEL-0011";

const MIRROR_FILE_ENV: &str = "GRDR_INTEL_MIRROR_FILE";

/// The mirror a server runs, built from the shipped feed list and the operator's file.
pub(crate) struct IntelMirror(Mirror<HttpTransport>);

impl IntelMirror {
    /// Reads the feed list and checks it, so a bad list refuses the start. None when the
    /// operator turned the network off or the server shares its store with replicas.
    pub(crate) fn from_environment(state: &AppState) -> Result<Option<Self>, CodedError> {
        let limits = state.limits.intel.clone();
        let file = std::env::var_os(MIRROR_FILE_ENV).map(PathBuf::from);
        let config = MirrorConfig::load(&limits, file.as_deref())?;
        Self::from_config(state, config, limits)
    }

    fn from_config(
        state: &AppState,
        config: MirrorConfig,
        limits: IntelLimits,
    ) -> Result<Option<Self>, CodedError> {
        if !config.operator.network {
            info!("Intel mirror off: the operator file sets network = false");
            return Ok(None);
        }
        if state.outbox_mode() == OutboxMode::Shared {
            warn!("Intel mirror off: a shared server has no single writer for it yet");
            return Ok(None);
        }
        let transport = HttpTransport::new(&limits)?;
        info!(feeds = config.feeds.len(), "Intel mirror feeds loaded");
        Ok(Some(Self(Mirror::new(
            state.clone(),
            transport,
            config,
            limits,
        ))))
    }

    /// Runs the mirror for the life of the server.
    pub(crate) fn spawn(self) {
        self.0.spawn();
    }
}
