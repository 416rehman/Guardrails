// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The bounds of `contracts/limits.toml` the launcher reads, through the typed loader of
//! `grdr-schema`. A file that cannot be read yields zero for every bound, which admits nothing.

use std::sync::LazyLock;

#[cfg(unix)]
use grdr_schema::limits::EndpointSandboxLimits;
use grdr_schema::limits::{LimitsConfig, load_embedded_limits};

static EMBEDDED: LazyLock<Option<LimitsConfig>> = LazyLock::new(|| load_embedded_limits().ok());

#[cfg(unix)]
pub(crate) fn sandbox(pick: impl FnOnce(&EndpointSandboxLimits) -> u32) -> u32 {
    EMBEDDED
        .as_ref()
        .map_or(0, |limits| pick(&limits.endpoint.sandbox))
}

/// How long the macOS Seatbelt helper may take to exec the contained program.
pub fn helper_exec_wait() -> std::time::Duration {
    std::time::Duration::from_millis(EMBEDDED.as_ref().map_or(0, |limits| {
        u64::from(limits.endpoint.sandbox.helper_exec_wait_ms)
    }))
}

pub(crate) fn seccomp_denied_rules_max() -> usize {
    EMBEDDED
        .as_ref()
        .map_or(0, |limits| limits.endpoint.sandbox.seccomp_denied_rules_max)
}

pub(crate) fn catalogue_file_max_bytes() -> u64 {
    EMBEDDED.as_ref().map_or(0, |limits| {
        limits.endpoint.linux_sensor.catalogue_file_max_bytes
    })
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_embedded_file_names_the_bridge_bounds() {
        assert!(sandbox(|limits| limits.bridge_io_timeout_s) > 0);
        assert!(sandbox(|limits| limits.bridge_connections_max) > 0);
        assert!(catalogue_file_max_bytes() > 0);
        assert!(!helper_exec_wait().is_zero());
    }
}
