// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[cli]` limits: typed loading and bound validation (GRDR-LIMITS-0001).

use crate::limits_parse::{SectionMap, req_u64};
use crate::limits_types::{CliLimits, LimitsError};

const SECTION: &str = "cli";
const MAX_QUERY_TIMEOUT_MS: u64 = 60_000;

pub(crate) fn parse_cli(sections: &SectionMap<'_>) -> Result<CliLimits, LimitsError> {
    Ok(CliLimits {
        lineage_query_timeout_ms: req_u64(sections, SECTION, "lineage_query_timeout_ms")?,
    })
}

pub(crate) fn validate_cli(cli: &CliLimits) -> Result<(), LimitsError> {
    if !(1..=MAX_QUERY_TIMEOUT_MS).contains(&cli.lineage_query_timeout_ms) {
        return Err(LimitsError::InvalidBound {
            key: format!("{SECTION}.lineage_query_timeout_ms"),
            reason: format!("must be in 1..={MAX_QUERY_TIMEOUT_MS}"),
        });
    }
    Ok(())
}
