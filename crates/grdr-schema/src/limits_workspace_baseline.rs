// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[workspace_baseline]`: bounds of the local workspace snapshot store (docs/design/16 section 9).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64};
use crate::limits_types::LimitsError;
use crate::limits_validate::ensure_positive_u64;

pub(crate) const WORKSPACE_BASELINE_SECTION: &str = "workspace_baseline";
pub(crate) const WORKSPACE_BASELINE_KEYS: &[&str] = &[
    "file_max_bytes",
    "files_max",
    "snapshot_max_bytes",
    "manifest_max_bytes",
];

/// Bounds of one workspace snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceBaselineLimits {
    /// Largest file whose prior content is copied; a larger file is reported as not restorable.
    pub file_max_bytes: u64,
    /// Most files one snapshot records; a larger workspace is refused.
    pub files_max: u32,
    /// Most bytes of prior content one snapshot keeps.
    pub snapshot_max_bytes: u64,
    /// Largest manifest or lifecycle record read back from disk, in bytes.
    pub manifest_max_bytes: u64,
}

pub(crate) fn parse_workspace_baseline(
    sections: &SectionMap<'_>,
) -> Result<WorkspaceBaselineLimits, LimitsError> {
    let s = WORKSPACE_BASELINE_SECTION;
    Ok(WorkspaceBaselineLimits {
        file_max_bytes: req_u64(sections, s, "file_max_bytes")?,
        files_max: req_u32(sections, s, "files_max")?,
        snapshot_max_bytes: req_u64(sections, s, "snapshot_max_bytes")?,
        manifest_max_bytes: req_u64(sections, s, "manifest_max_bytes")?,
    })
}

pub(crate) fn validate_workspace_baseline(
    limits: &WorkspaceBaselineLimits,
) -> Result<(), LimitsError> {
    ensure_positive_u64("workspace_baseline.file_max_bytes", limits.file_max_bytes)?;
    ensure_positive_u64("workspace_baseline.files_max", u64::from(limits.files_max))?;
    ensure_positive_u64(
        "workspace_baseline.snapshot_max_bytes",
        limits.snapshot_max_bytes,
    )?;
    ensure_positive_u64(
        "workspace_baseline.manifest_max_bytes",
        limits.manifest_max_bytes,
    )?;
    if limits.file_max_bytes > limits.snapshot_max_bytes {
        return Err(LimitsError::InvalidBound {
            key: format!("{WORKSPACE_BASELINE_SECTION}.file_max_bytes"),
            reason: "must not exceed snapshot_max_bytes".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};

    #[test]
    fn workspace_baseline_limits_parse_and_reject_missing_or_inverted() {
        let good = load_embedded_limits().unwrap().workspace_baseline;
        assert_eq!(good.file_max_bytes, 33_554_432);

        let missing = EMBEDDED_LIMITS_TOML.replace("files_max =", "# removed =");
        assert!(parse_limits_toml(&missing).is_err());

        let inverted = EMBEDDED_LIMITS_TOML
            .replace("file_max_bytes = 33554432", "file_max_bytes = 2147483648");
        assert!(parse_limits_toml(&inverted).is_err());
    }
}
