// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.hook]` limits: how deep the hook shim scans an agent's JSON payload and how large
//! its offline spool may grow before the oldest records are dropped (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const HOOK_SECTION: &str = "endpoint.hook";
pub(crate) const HOOK_KEYS: &[&str] = &["json_max_depth", "offline_spool_cap_bytes"];
pub(crate) const HOOK_ALLOWED_SECTION: (&str, &[&str]) = (HOOK_SECTION, HOOK_KEYS);

const MAX_JSON_DEPTH: usize = 64;
const MIN_OFFLINE_SPOOL_CAP_BYTES: u64 = 64 * 1024;
const MAX_OFFLINE_SPOOL_CAP_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointHookLimits {
    /// Deepest object or array nesting the shim accepts in a hook payload.
    pub json_max_depth: usize,
    /// Size of the offline spool file the shim appends to while the daemon is unreachable.
    pub offline_spool_cap_bytes: u64,
}

pub(crate) fn parse_hook(sections: &SectionMap<'_>) -> Result<EndpointHookLimits, LimitsError> {
    Ok(EndpointHookLimits {
        json_max_depth: req_usize(sections, HOOK_SECTION, "json_max_depth")?,
        offline_spool_cap_bytes: req_u64(sections, HOOK_SECTION, "offline_spool_cap_bytes")?,
    })
}

pub(crate) fn validate_hook(limits: &EndpointHookLimits) -> Result<(), LimitsError> {
    if !(1..=MAX_JSON_DEPTH).contains(&limits.json_max_depth) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.json_max_depth"),
            reason: format!("must be in 1..={MAX_JSON_DEPTH}"),
        });
    }
    if !(MIN_OFFLINE_SPOOL_CAP_BYTES..=MAX_OFFLINE_SPOOL_CAP_BYTES)
        .contains(&limits.offline_spool_cap_bytes)
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_spool_cap_bytes"),
            reason: format!(
                "must be in {MIN_OFFLINE_SPOOL_CAP_BYTES}..={MAX_OFFLINE_SPOOL_CAP_BYTES}"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_limits_out_of_bounds_are_refused() {
        let ok = EndpointHookLimits {
            json_max_depth: 16,
            offline_spool_cap_bytes: 4 * 1024 * 1024,
        };
        assert!(validate_hook(&ok).is_ok());
        for bad in [
            EndpointHookLimits {
                json_max_depth: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                json_max_depth: MAX_JSON_DEPTH + 1,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_spool_cap_bytes: MIN_OFFLINE_SPOOL_CAP_BYTES - 1,
                ..ok.clone()
            },
        ] {
            assert!(validate_hook(&bad).is_err(), "{bad:?}");
        }
    }
}
