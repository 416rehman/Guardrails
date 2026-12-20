// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.discovery]`: per-artifact discovery, streaming hash, nested skill, and daemon
//! workspace cache bounds (`docs/design/05` section 6, `DI-31`, `P15`).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const DISCOVERY_SECTION: &str = "endpoint.discovery";
pub(crate) const DISCOVERY_KEYS: &[&str] = &[
    "artifact_max_bytes",
    "artifact_max_files",
    "artifact_read_chunk_bytes",
    "artifact_max_skill_depth",
    "artifact_max_dir_entries",
    "artifact_manifest_max_bytes",
    "artifact_max_referenced_files",
    "artifact_max_workspace_cache_entries",
];

const MAX_ARTIFACT_BYTES_CEILING: u64 = 268_435_456;
const MAX_FILES_CEILING: usize = 100_000;
const MIN_CHUNK_BYTES: usize = 1_024;
const MAX_CHUNK_BYTES: usize = 1_048_576;
const MAX_SKILL_DEPTH_CEILING: usize = 16;
const MAX_DIR_ENTRIES_CEILING: usize = 100_000;
const MAX_MANIFEST_BYTES_CEILING: u64 = 16_777_216;
const MAX_REFERENCED_FILES_CEILING: usize = 4_096;
const MAX_WORKSPACE_CACHE_CEILING: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointDiscoveryLimits {
    pub artifact_max_bytes: u64,
    pub artifact_max_files: usize,
    pub artifact_read_chunk_bytes: usize,
    pub artifact_max_skill_depth: usize,
    pub artifact_max_dir_entries: usize,
    pub artifact_manifest_max_bytes: u64,
    pub artifact_max_referenced_files: usize,
    pub artifact_max_workspace_cache_entries: usize,
}

pub(crate) fn parse_discovery(
    sections: &SectionMap<'_>,
) -> Result<EndpointDiscoveryLimits, LimitsError> {
    let s = DISCOVERY_SECTION;
    Ok(EndpointDiscoveryLimits {
        artifact_max_bytes: req_u64(sections, s, "artifact_max_bytes")?,
        artifact_max_files: req_usize(sections, s, "artifact_max_files")?,
        artifact_read_chunk_bytes: req_usize(sections, s, "artifact_read_chunk_bytes")?,
        artifact_max_skill_depth: req_usize(sections, s, "artifact_max_skill_depth")?,
        artifact_max_dir_entries: req_usize(sections, s, "artifact_max_dir_entries")?,
        artifact_manifest_max_bytes: req_u64(sections, s, "artifact_manifest_max_bytes")?,
        artifact_max_referenced_files: req_usize(sections, s, "artifact_max_referenced_files")?,
        artifact_max_workspace_cache_entries: req_usize(
            sections,
            s,
            "artifact_max_workspace_cache_entries",
        )?,
    })
}

pub(crate) fn validate_discovery(limits: &EndpointDiscoveryLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{DISCOVERY_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    if limits.artifact_max_bytes == 0 || limits.artifact_max_bytes > MAX_ARTIFACT_BYTES_CEILING {
        return Err(bad("artifact_max_bytes", "must be in 1..=268435456"));
    }
    if limits.artifact_max_files == 0 || limits.artifact_max_files > MAX_FILES_CEILING {
        return Err(bad("artifact_max_files", "must be in 1..=100000"));
    }
    if limits.artifact_read_chunk_bytes < MIN_CHUNK_BYTES
        || limits.artifact_read_chunk_bytes > MAX_CHUNK_BYTES
    {
        return Err(bad(
            "artifact_read_chunk_bytes",
            "must be in 1024..=1048576",
        ));
    }
    if limits.artifact_max_skill_depth == 0
        || limits.artifact_max_skill_depth > MAX_SKILL_DEPTH_CEILING
    {
        return Err(bad("artifact_max_skill_depth", "must be in 1..=16"));
    }
    if limits.artifact_max_dir_entries < limits.artifact_max_files
        || limits.artifact_max_dir_entries > MAX_DIR_ENTRIES_CEILING
    {
        return Err(bad(
            "artifact_max_dir_entries",
            "must be at least artifact_max_files and at most 100000",
        ));
    }
    if limits.artifact_manifest_max_bytes == 0
        || limits.artifact_manifest_max_bytes > MAX_MANIFEST_BYTES_CEILING
    {
        return Err(bad(
            "artifact_manifest_max_bytes",
            "must be in 1..=16777216",
        ));
    }
    if limits.artifact_max_referenced_files == 0
        || limits.artifact_max_referenced_files > MAX_REFERENCED_FILES_CEILING
    {
        return Err(bad("artifact_max_referenced_files", "must be in 1..=4096"));
    }
    if limits.artifact_max_workspace_cache_entries == 0
        || limits.artifact_max_workspace_cache_entries > MAX_WORKSPACE_CACHE_CEILING
    {
        return Err(bad(
            "artifact_max_workspace_cache_entries",
            "must be in 1..=4096",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn embedded() -> EndpointDiscoveryLimits {
        load_embedded_limits()
            .expect("embedded limits parse")
            .endpoint
            .discovery
    }

    #[test]
    fn embedded_discovery_limits_validate() {
        validate_discovery(&embedded()).expect("embedded discovery limits are valid");
    }

    #[test]
    fn invalid_discovery_bounds_are_rejected() {
        let mut limits = embedded();
        limits.artifact_max_dir_entries = limits.artifact_max_files.saturating_sub(1);
        assert!(validate_discovery(&limits).is_err());

        let mut limits = embedded();
        limits.artifact_read_chunk_bytes = 64;
        assert!(validate_discovery(&limits).is_err());

        let mut limits = embedded();
        limits.artifact_max_skill_depth = 0;
        assert!(validate_discovery(&limits).is_err());
    }
}
