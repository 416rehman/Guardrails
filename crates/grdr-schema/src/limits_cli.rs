// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[cli]` limits: typed loading and bound validation (GRDR-LIMITS-0001).

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::{CliLimits, LimitsError};

const SECTION: &str = "cli";
const MAX_QUERY_TIMEOUT_MS: u64 = 60_000;
const MAX_SERVICE_CONFIRM_ATTEMPTS: usize = 300;
const MIN_SERVICE_CONFIRM_POLL_DELAY_MS: u64 = 10;
const MAX_SERVICE_CONFIRM_POLL_DELAY_MS: u64 = 10_000;

pub(crate) fn parse_cli(sections: &SectionMap<'_>) -> Result<CliLimits, LimitsError> {
    Ok(CliLimits {
        lineage_query_timeout_ms: req_u64(sections, SECTION, "lineage_query_timeout_ms")?,
        service_confirm_attempts: req_usize(sections, SECTION, "service_confirm_attempts")?,
        service_confirm_poll_delay_ms: req_u64(sections, SECTION, "service_confirm_poll_delay_ms")?,
    })
}

pub(crate) fn validate_cli(cli: &CliLimits) -> Result<(), LimitsError> {
    if !(1..=MAX_QUERY_TIMEOUT_MS).contains(&cli.lineage_query_timeout_ms) {
        return Err(LimitsError::InvalidBound {
            key: format!("{SECTION}.lineage_query_timeout_ms"),
            reason: format!("must be in 1..={MAX_QUERY_TIMEOUT_MS}"),
        });
    }
    if !(1..=MAX_SERVICE_CONFIRM_ATTEMPTS).contains(&cli.service_confirm_attempts) {
        return Err(LimitsError::InvalidBound {
            key: format!("{SECTION}.service_confirm_attempts"),
            reason: format!("must be in 1..={MAX_SERVICE_CONFIRM_ATTEMPTS}"),
        });
    }
    if !(MIN_SERVICE_CONFIRM_POLL_DELAY_MS..=MAX_SERVICE_CONFIRM_POLL_DELAY_MS)
        .contains(&cli.service_confirm_poll_delay_ms)
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{SECTION}.service_confirm_poll_delay_ms"),
            reason: format!(
                "must be in {MIN_SERVICE_CONFIRM_POLL_DELAY_MS}..={MAX_SERVICE_CONFIRM_POLL_DELAY_MS}"
            ),
        });
    }
    Ok(())
}
