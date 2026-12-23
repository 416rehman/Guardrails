// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[workspace_baseline]`: bounds and retention of the local workspace snapshot store
//! (docs/design/16 section 9).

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
    "device_max_bytes",
    "max_sessions",
    "finished_retention_hours",
    "staging_max_age_secs",
];

/// Bounds and retention policy of the local workspace snapshot store.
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
    /// Most bytes of snapshot data retained across the device before evicting oldest finished snapshots.
    pub device_max_bytes: u64,
    /// Most sessions retained across the device before evicting oldest finished snapshots.
    pub max_sessions: u32,
    /// Hours a finished snapshot is retained after it ends.
    pub finished_retention_hours: u64,
    /// Seconds an orphaned `.staging-*` directory is kept before pruning removes it.
    pub staging_max_age_secs: u64,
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
        device_max_bytes: req_u64(sections, s, "device_max_bytes")?,
        max_sessions: req_u32(sections, s, "max_sessions")?,
        finished_retention_hours: req_u64(sections, s, "finished_retention_hours")?,
        staging_max_age_secs: req_u64(sections, s, "staging_max_age_secs")?,
    })
}

pub fn validate_workspace_baseline(limits: &WorkspaceBaselineLimits) -> Result<(), LimitsError> {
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
    ensure_positive_u64(
        "workspace_baseline.device_max_bytes",
        limits.device_max_bytes,
    )?;
    ensure_positive_u64(
        "workspace_baseline.max_sessions",
        u64::from(limits.max_sessions),
    )?;
    ensure_positive_u64(
        "workspace_baseline.finished_retention_hours",
        limits.finished_retention_hours,
    )?;
    ensure_positive_u64(
        "workspace_baseline.staging_max_age_secs",
        limits.staging_max_age_secs,
    )?;
    if limits.file_max_bytes > limits.snapshot_max_bytes {
        return Err(LimitsError::InvalidBound {
            key: format!("{WORKSPACE_BASELINE_SECTION}.file_max_bytes"),
            reason: "must not exceed snapshot_max_bytes".to_owned(),
        });
    }
    if limits.snapshot_max_bytes > limits.device_max_bytes {
        return Err(LimitsError::InvalidBound {
            key: format!("{WORKSPACE_BASELINE_SECTION}.snapshot_max_bytes"),
            reason: "must not exceed device_max_bytes".to_owned(),
        });
    }
    if limits
        .finished_retention_hours
        .checked_mul(3_600_000)
        .and_then(|ms| i64::try_from(ms).ok())
        .is_none()
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{WORKSPACE_BASELINE_SECTION}.finished_retention_hours"),
            reason: "duration overflows signed milliseconds".to_owned(),
        });
    }
    if limits
        .staging_max_age_secs
        .checked_mul(1_000)
        .and_then(|ms| i64::try_from(ms).ok())
        .is_none()
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{WORKSPACE_BASELINE_SECTION}.staging_max_age_secs"),
            reason: "duration overflows signed milliseconds".to_owned(),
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
        assert_eq!(good.device_max_bytes, 5_368_709_120);
        assert_eq!(good.max_sessions, 10);
        assert_eq!(good.finished_retention_hours, 72);
        assert_eq!(good.staging_max_age_secs, 3_600);

        for removed in [
            "files_max =",
            "device_max_bytes =",
            "max_sessions =",
            "finished_retention_hours =",
            "staging_max_age_secs =",
        ] {
            let missing = EMBEDDED_LIMITS_TOML.replace(removed, "# removed =");
            assert!(parse_limits_toml(&missing).is_err(), "{removed}");
        }

        let inverted_file = EMBEDDED_LIMITS_TOML
            .replace("file_max_bytes = 33554432", "file_max_bytes = 2147483648");
        assert!(parse_limits_toml(&inverted_file).is_err());

        let inverted_device = EMBEDDED_LIMITS_TOML.replace(
            "device_max_bytes = 5368709120",
            "device_max_bytes = 536870912",
        );
        assert!(parse_limits_toml(&inverted_device).is_err());

        let overflow_hours = EMBEDDED_LIMITS_TOML.replace(
            "finished_retention_hours = 72",
            "finished_retention_hours = 9223372036854775807",
        );
        assert!(parse_limits_toml(&overflow_hours).is_err());

        let overflow_staging = EMBEDDED_LIMITS_TOML.replace(
            "staging_max_age_secs = 3600",
            "staging_max_age_secs = 9223372036854775807",
        );
        assert!(parse_limits_toml(&overflow_staging).is_err());
    }
}
