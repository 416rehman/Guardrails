// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[airgap]` limits: bundle, mirror, ceremony and artefact verification bounds.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const AIRGAP_SECTION: &str = "airgap";

pub(crate) const AIRGAP_KEYS: &[&str] = &[
    "max_pack_files",
    "max_asset_file_bytes",
    "max_part_bytes",
    "max_parts_count",
    "max_reassembled_archive_bytes",
    "max_buffered_archive_bytes",
    "stream_chunk_bytes",
    "max_archive_entries",
    "max_parts_manifest_bytes",
    "max_archive_entry_bytes",
    "max_mirror_json_bytes",
    "max_mirror_target_bytes",
    "max_mirror_redirect_hops",
    "mirror_http_timeout_s",
    "max_ceremony_json_bytes",
    "max_key_file_bytes",
    "max_state_json_bytes",
    "max_installed_manifest_bytes",
    "max_resume_json_bytes",
    "max_root_metadata_bytes",
    "max_artefact_bytes",
    "max_meta_json_bytes",
    "default_bundle_expires_days",
    "default_root_expires_days",
    "max_root_expires_days",
    "max_ceremony_draft_skew_s",
    "default_freshness_vouch_hours",
    "max_freshness_vouch_hours",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapLimits {
    pub max_pack_files: usize,
    pub max_asset_file_bytes: u64,
    pub max_part_bytes: u64,
    pub max_parts_count: usize,
    /// Largest archive a streaming reader accepts, summed over every member and padding block.
    pub max_reassembled_archive_bytes: u64,
    /// Largest archive a caller may hold in memory at once (packs, small exports).
    pub max_buffered_archive_bytes: u64,
    /// Copy buffer for streaming reads and writes.
    pub stream_chunk_bytes: usize,
    pub max_archive_entries: usize,
    pub max_parts_manifest_bytes: u64,
    pub max_archive_entry_bytes: u64,
    pub max_mirror_json_bytes: u64,
    pub max_mirror_target_bytes: u64,
    pub max_mirror_redirect_hops: usize,
    pub mirror_http_timeout_s: u64,
    pub max_ceremony_json_bytes: u64,
    pub max_key_file_bytes: u64,
    pub max_state_json_bytes: u64,
    pub max_installed_manifest_bytes: u64,
    pub max_resume_json_bytes: u64,
    pub max_root_metadata_bytes: u64,
    pub max_artefact_bytes: u64,
    pub max_meta_json_bytes: u64,
    pub default_bundle_expires_days: u32,
    pub default_root_expires_days: u32,
    pub max_root_expires_days: u32,
    pub max_ceremony_draft_skew_s: u64,
    pub default_freshness_vouch_hours: u32,
    pub max_freshness_vouch_hours: u32,
}

pub(crate) fn parse_airgap(sections: &SectionMap<'_>) -> Result<AirgapLimits, LimitsError> {
    let s = AIRGAP_SECTION;
    Ok(AirgapLimits {
        max_pack_files: req_usize(sections, s, "max_pack_files")?,
        max_asset_file_bytes: req_u64(sections, s, "max_asset_file_bytes")?,
        max_part_bytes: req_u64(sections, s, "max_part_bytes")?,
        max_parts_count: req_usize(sections, s, "max_parts_count")?,
        max_reassembled_archive_bytes: req_u64(sections, s, "max_reassembled_archive_bytes")?,
        max_buffered_archive_bytes: req_u64(sections, s, "max_buffered_archive_bytes")?,
        stream_chunk_bytes: req_usize(sections, s, "stream_chunk_bytes")?,
        max_archive_entries: req_usize(sections, s, "max_archive_entries")?,
        max_parts_manifest_bytes: req_u64(sections, s, "max_parts_manifest_bytes")?,
        max_archive_entry_bytes: req_u64(sections, s, "max_archive_entry_bytes")?,
        max_mirror_json_bytes: req_u64(sections, s, "max_mirror_json_bytes")?,
        max_mirror_target_bytes: req_u64(sections, s, "max_mirror_target_bytes")?,
        max_mirror_redirect_hops: req_usize(sections, s, "max_mirror_redirect_hops")?,
        mirror_http_timeout_s: req_u64(sections, s, "mirror_http_timeout_s")?,
        max_ceremony_json_bytes: req_u64(sections, s, "max_ceremony_json_bytes")?,
        max_key_file_bytes: req_u64(sections, s, "max_key_file_bytes")?,
        max_state_json_bytes: req_u64(sections, s, "max_state_json_bytes")?,
        max_installed_manifest_bytes: req_u64(sections, s, "max_installed_manifest_bytes")?,
        max_resume_json_bytes: req_u64(sections, s, "max_resume_json_bytes")?,
        max_root_metadata_bytes: req_u64(sections, s, "max_root_metadata_bytes")?,
        max_artefact_bytes: req_u64(sections, s, "max_artefact_bytes")?,
        max_meta_json_bytes: req_u64(sections, s, "max_meta_json_bytes")?,
        default_bundle_expires_days: req_u32(sections, s, "default_bundle_expires_days")?,
        default_root_expires_days: req_u32(sections, s, "default_root_expires_days")?,
        max_root_expires_days: req_u32(sections, s, "max_root_expires_days")?,
        max_ceremony_draft_skew_s: req_u64(sections, s, "max_ceremony_draft_skew_s")?,
        default_freshness_vouch_hours: req_u32(sections, s, "default_freshness_vouch_hours")?,
        max_freshness_vouch_hours: req_u32(sections, s, "max_freshness_vouch_hours")?,
    })
}

pub(crate) fn validate_airgap(l: &AirgapLimits) -> Result<(), LimitsError> {
    let positive = [
        (
            "airgap.max_pack_files",
            u64::try_from(l.max_pack_files).unwrap_or(u64::MAX),
        ),
        ("airgap.max_asset_file_bytes", l.max_asset_file_bytes),
        ("airgap.max_part_bytes", l.max_part_bytes),
        (
            "airgap.max_parts_count",
            u64::try_from(l.max_parts_count).unwrap_or(u64::MAX),
        ),
        (
            "airgap.max_reassembled_archive_bytes",
            l.max_reassembled_archive_bytes,
        ),
        (
            "airgap.max_buffered_archive_bytes",
            l.max_buffered_archive_bytes,
        ),
        (
            "airgap.stream_chunk_bytes",
            u64::try_from(l.stream_chunk_bytes).unwrap_or(u64::MAX),
        ),
        (
            "airgap.max_archive_entries",
            u64::try_from(l.max_archive_entries).unwrap_or(u64::MAX),
        ),
        ("airgap.max_archive_entry_bytes", l.max_archive_entry_bytes),
        (
            "airgap.max_parts_manifest_bytes",
            l.max_parts_manifest_bytes,
        ),
        ("airgap.max_mirror_json_bytes", l.max_mirror_json_bytes),
        ("airgap.max_mirror_target_bytes", l.max_mirror_target_bytes),
        (
            "airgap.max_mirror_redirect_hops",
            u64::try_from(l.max_mirror_redirect_hops).unwrap_or(u64::MAX),
        ),
        ("airgap.mirror_http_timeout_s", l.mirror_http_timeout_s),
        ("airgap.max_ceremony_json_bytes", l.max_ceremony_json_bytes),
        ("airgap.max_key_file_bytes", l.max_key_file_bytes),
        ("airgap.max_state_json_bytes", l.max_state_json_bytes),
        (
            "airgap.max_installed_manifest_bytes",
            l.max_installed_manifest_bytes,
        ),
        ("airgap.max_resume_json_bytes", l.max_resume_json_bytes),
        ("airgap.max_root_metadata_bytes", l.max_root_metadata_bytes),
        ("airgap.max_artefact_bytes", l.max_artefact_bytes),
        ("airgap.max_meta_json_bytes", l.max_meta_json_bytes),
        (
            "airgap.default_bundle_expires_days",
            u64::from(l.default_bundle_expires_days),
        ),
        (
            "airgap.default_root_expires_days",
            u64::from(l.default_root_expires_days),
        ),
        (
            "airgap.max_root_expires_days",
            u64::from(l.max_root_expires_days),
        ),
        (
            "airgap.max_ceremony_draft_skew_s",
            l.max_ceremony_draft_skew_s,
        ),
        (
            "airgap.default_freshness_vouch_hours",
            u64::from(l.default_freshness_vouch_hours),
        ),
        (
            "airgap.max_freshness_vouch_hours",
            u64::from(l.max_freshness_vouch_hours),
        ),
    ];
    for (key, value) in positive {
        if value == 0 {
            return Err(LimitsError::InvalidBound {
                key: key.to_owned(),
                reason: "must be > 0".into(),
            });
        }
    }
    if l.default_root_expires_days > l.max_root_expires_days {
        return Err(LimitsError::InvalidBound {
            key: "airgap.default_root_expires_days".into(),
            reason: "exceeds airgap.max_root_expires_days".into(),
        });
    }
    if l.default_freshness_vouch_hours > l.max_freshness_vouch_hours {
        return Err(LimitsError::InvalidBound {
            key: "airgap.default_freshness_vouch_hours".into(),
            reason: "exceeds airgap.max_freshness_vouch_hours".into(),
        });
    }
    if l.max_part_bytes > l.max_reassembled_archive_bytes {
        return Err(LimitsError::InvalidBound {
            key: "airgap.max_part_bytes".into(),
            reason: "exceeds airgap.max_reassembled_archive_bytes".into(),
        });
    }
    if l.max_buffered_archive_bytes > l.max_reassembled_archive_bytes {
        return Err(LimitsError::InvalidBound {
            key: "airgap.max_buffered_archive_bytes".into(),
            reason: "exceeds airgap.max_reassembled_archive_bytes".into(),
        });
    }
    if u64::try_from(l.stream_chunk_bytes).unwrap_or(u64::MAX) > l.max_buffered_archive_bytes {
        return Err(LimitsError::InvalidBound {
            key: "airgap.stream_chunk_bytes".into(),
            reason: "exceeds airgap.max_buffered_archive_bytes".into(),
        });
    }
    if l.max_archive_entry_bytes > l.max_reassembled_archive_bytes {
        return Err(LimitsError::InvalidBound {
            key: "airgap.max_archive_entry_bytes".into(),
            reason: "exceeds airgap.max_reassembled_archive_bytes".into(),
        });
    }
    if l.max_archive_entry_bytes > 0o777_7777_7777 {
        return Err(LimitsError::InvalidBound {
            key: "airgap.max_archive_entry_bytes".into(),
            reason: "exceeds POSIX ustar 11-digit octal size limit".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};

    #[test]
    fn embedded_airgap_limits_load() {
        let limits = load_embedded_limits().unwrap().airgap;
        assert!(limits.default_root_expires_days <= limits.max_root_expires_days);
        assert!(limits.max_ceremony_draft_skew_s > 0);
        assert!(limits.default_freshness_vouch_hours <= limits.max_freshness_vouch_hours);
        assert!(limits.max_part_bytes <= limits.max_reassembled_archive_bytes);
    }

    #[test]
    fn default_root_expiry_above_cap_is_rejected() {
        let src = EMBEDDED_LIMITS_TOML.replace(
            "default_root_expires_days = 365",
            "default_root_expires_days = 731",
        );
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(err.contains("airgap.default_root_expires_days"), "{err}");
    }

    #[test]
    fn default_vouch_above_cap_is_rejected() {
        let src = EMBEDDED_LIMITS_TOML.replace(
            "default_freshness_vouch_hours = 720",
            "default_freshness_vouch_hours = 721",
        );
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(
            err.contains("airgap.default_freshness_vouch_hours"),
            "{err}"
        );
    }

    #[test]
    fn buffered_bound_above_the_stream_bound_is_rejected() {
        let src = EMBEDDED_LIMITS_TOML.replace(
            "max_buffered_archive_bytes = 67108864",
            "max_buffered_archive_bytes = 137438953473",
        );
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(err.contains("airgap.max_buffered_archive_bytes"), "{err}");
    }

    #[test]
    fn bundles_stream_in_parts_of_two_gibibytes() {
        let limits = load_embedded_limits().unwrap().airgap;
        assert_eq!(limits.max_part_bytes, 2 * 1024 * 1024 * 1024);
        assert!(limits.max_reassembled_archive_bytes > limits.max_part_bytes);
        assert!(limits.max_buffered_archive_bytes < limits.max_part_bytes);
    }

    #[test]
    fn unknown_airgap_key_is_rejected() {
        let src = EMBEDDED_LIMITS_TOML.replace("[airgap]\n", "[airgap]\nunexpected_bound = 1\n");
        assert!(parse_limits_toml(&src).is_err());
    }

    #[test]
    fn airgap_cross_field_bounds_are_enforced() {
        let zero_parts_manifest = EMBEDDED_LIMITS_TOML.replace(
            "max_parts_manifest_bytes = 2097152",
            "max_parts_manifest_bytes = 0",
        );
        assert!(
            parse_limits_toml(&zero_parts_manifest)
                .unwrap_err()
                .to_string()
                .contains("airgap.max_parts_manifest_bytes")
        );
        let chunk_over_buf = EMBEDDED_LIMITS_TOML.replace(
            "stream_chunk_bytes = 1048576",
            "stream_chunk_bytes = 67108865",
        );
        assert!(
            parse_limits_toml(&chunk_over_buf)
                .unwrap_err()
                .to_string()
                .contains("airgap.stream_chunk_bytes")
        );
        let entry_over_ustar = EMBEDDED_LIMITS_TOML.replace(
            "max_archive_entry_bytes = 8589934591",
            "max_archive_entry_bytes = 8589934592",
        );
        assert!(
            parse_limits_toml(&entry_over_ustar)
                .unwrap_err()
                .to_string()
                .contains("airgap.max_archive_entry_bytes")
        );
        let entry_over_total = EMBEDDED_LIMITS_TOML.replace(
            "max_reassembled_archive_bytes = 137438953472",
            "max_reassembled_archive_bytes = 2147483648",
        );
        assert!(
            parse_limits_toml(&entry_over_total)
                .unwrap_err()
                .to_string()
                .contains("airgap.max_archive_entry_bytes")
        );
    }
}
