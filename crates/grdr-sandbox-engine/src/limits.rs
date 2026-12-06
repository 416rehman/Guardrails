// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The bounds of `contracts/limits.toml` the launcher reads, through the typed loader of
//! `grdr-schema`. A file that cannot be read yields zero for every bound, which admits nothing.

#[cfg(unix)]
use std::sync::LazyLock;

#[cfg(unix)]
use grdr_schema::limits::{EndpointSandboxLimits, LimitsConfig, load_embedded_limits};

#[cfg(unix)]
static EMBEDDED: LazyLock<Option<LimitsConfig>> = LazyLock::new(|| load_embedded_limits().ok());

#[cfg(unix)]
pub(crate) fn sandbox(pick: impl FnOnce(&EndpointSandboxLimits) -> u32) -> u32 {
    EMBEDDED
        .as_ref()
        .map_or(0, |limits| pick(&limits.endpoint.sandbox))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_file_names_the_bridge_bounds() {
        assert!(sandbox(|limits| limits.bridge_io_timeout_s) > 0);
        assert!(sandbox(|limits| limits.bridge_connections_max) > 0);
    }
}
