// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[updater]` and `[airgap]` bounds from `contracts/limits.toml`, loaded once per process.

use std::sync::OnceLock;

use grdr_schema::limits::{AirgapLimits, UpdaterLimits, load_embedded_limits};

use crate::UpdateError;

static UPDATER_LIMITS: OnceLock<Result<UpdaterLimits, String>> = OnceLock::new();
static AIRGAP_LIMITS: OnceLock<Result<AirgapLimits, String>> = OnceLock::new();

pub fn updater_limits() -> Result<&'static UpdaterLimits, UpdateError> {
    UPDATER_LIMITS
        .get_or_init(|| {
            load_embedded_limits()
                .map(|cfg| cfg.updater)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|detail| UpdateError::MalformedMetadata(detail.clone()))
}

pub(crate) fn ceremony_limits() -> Result<&'static AirgapLimits, UpdateError> {
    AIRGAP_LIMITS
        .get_or_init(|| {
            load_embedded_limits()
                .map(|cfg| cfg.airgap)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|detail| UpdateError::MalformedMetadata(detail.clone()))
}
