// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[updater]` bounds of `contracts/limits.toml` as the updater's error type.

use grdr_schema::limits::UpdaterLimits;
use grdr_update::updater_limits;

use crate::error::UpdaterError;

pub fn limits() -> Result<&'static UpdaterLimits, UpdaterError> {
    updater_limits().map_err(|e| UpdaterError::Io {
        detail: format!("updater limits unavailable: {e}"),
    })
}
