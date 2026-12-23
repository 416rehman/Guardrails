// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.hook]` limits: how deep the hook shim scans an agent's JSON payload, how large its
//! offline spool may grow before the oldest records are dropped, and how the daemon seals that
//! spool into the audit spool (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const HOOK_SECTION: &str = "endpoint.hook";
pub(crate) const HOOK_KEYS: &[&str] = &[
    "json_max_depth",
    "offline_spool_cap_bytes",
    "offline_ingest_cadence_s",
    "offline_ingest_records_per_lock",
    "offline_ingest_records_per_pass",
    "offline_ingest_max_buckets_per_pass",
    "offline_ingest_max_buckets_per_owner",
    "offline_ingest_max_scan_entries",
    "offline_ingest_pass_budget_ms",
    "offline_fallback_alloc_rounds",
    "offline_bucket_pointer_max_bytes",
    "offline_write_max_attempts",
    "offline_lock_timeout_ms",
    "offline_lock_poll_ms",
    "browser_field_max_bytes",
    "browser_url_path_max_bytes",
    "browser_list_max_items",
    "browser_event_dedup_max",
];
pub(crate) const HOOK_ALLOWED_SECTION: (&str, &[&str]) = (HOOK_SECTION, HOOK_KEYS);

const MAX_JSON_DEPTH: usize = 64;
const MIN_OFFLINE_SPOOL_CAP_BYTES: u64 = 64 * 1024;
const MAX_OFFLINE_SPOOL_CAP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_INGEST_CADENCE_S: u64 = 3600;
const MAX_INGEST_RECORDS_PER_LOCK: usize = 4096;
const MAX_INGEST_RECORDS_PER_PASS: usize = 65_536;
const MAX_INGEST_BUCKETS_PER_PASS: usize = 4096;
const MAX_INGEST_BUCKETS_PER_OWNER: usize = 1024;
const MAX_INGEST_SCAN_ENTRIES: usize = 65_536;
const MAX_INGEST_PASS_BUDGET_MS: u64 = 60_000;
const MAX_FALLBACK_ALLOC_ROUNDS: usize = 64;
const MIN_BUCKET_POINTER_MAX_BYTES: u64 = 64;
const MAX_BUCKET_POINTER_MAX_BYTES: u64 = 4096;
const MAX_WRITE_ATTEMPTS: usize = 16;
const MAX_OFFLINE_LOCK_TIMEOUT_MS: u64 = 60_000;
const MIN_BROWSER_FIELD_MAX_BYTES: usize = 64;
const MAX_BROWSER_FIELD_MAX_BYTES: usize = 16_384;
const MIN_BROWSER_URL_PATH_MAX_BYTES: usize = 128;
const MAX_BROWSER_URL_PATH_MAX_BYTES: usize = 65_536;
const MAX_BROWSER_LIST_ITEMS: usize = 1024;
const MAX_BROWSER_EVENT_DEDUP: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointHookLimits {
    /// Deepest object or array nesting the shim accepts in a hook payload.
    pub json_max_depth: usize,
    /// Size of the offline spool file the shim appends to while the daemon is unreachable.
    pub offline_spool_cap_bytes: u64,
    /// Seconds between the daemon's passes that seal the offline spool.
    pub offline_ingest_cadence_s: u64,
    /// Records sealed under one hold of the daemon state lock, so decisions never wait long.
    pub offline_ingest_records_per_lock: usize,
    /// Records one pass seals; the rest of a large spool waits for the next pass.
    pub offline_ingest_records_per_pass: usize,
    /// Protected dropbox buckets claimed in one background pass across all owners.
    pub offline_ingest_max_buckets_per_pass: usize,
    /// Protected dropbox buckets probed per verified owner in one pass.
    pub offline_ingest_max_buckets_per_owner: usize,
    /// Maximum directory entries scanned in the Protected dropbox root per pass.
    pub offline_ingest_max_scan_entries: usize,
    /// Time budget in milliseconds for one offline spool ingest sweep.
    pub offline_ingest_pass_budget_ms: u64,
    /// Random suffix allocation rounds attempted when creating a Protected fallback bucket.
    pub offline_fallback_alloc_rounds: usize,
    /// Maximum byte length accepted when reading the cached Protected fallback bucket pointer.
    pub offline_bucket_pointer_max_bytes: u64,
    /// Maximum write attempts when an unsealed Protected bucket is reaped mid-write.
    pub offline_write_max_attempts: usize,
    /// Per-attempt wait timeout in milliseconds when acquiring the offline hook spool file lock.
    pub offline_lock_timeout_ms: u64,
    /// Polling interval in milliseconds while waiting for the offline hook spool file lock.
    pub offline_lock_poll_ms: u64,
    /// Maximum byte length accepted for browser native host string fields and list items.
    pub browser_field_max_bytes: usize,
    /// Maximum byte length accepted for `url_path` in browser native host decide requests.
    pub browser_url_path_max_bytes: usize,
    /// Maximum entries in browser native host `secret_rule_ids` and `file_extensions` lists.
    pub browser_list_max_items: usize,
    /// Maximum recent `(session_id, event_id)` entries kept for browser event deduplication.
    pub browser_event_dedup_max: usize,
}

pub(crate) fn parse_hook(sections: &SectionMap<'_>) -> Result<EndpointHookLimits, LimitsError> {
    Ok(EndpointHookLimits {
        json_max_depth: req_usize(sections, HOOK_SECTION, "json_max_depth")?,
        offline_spool_cap_bytes: req_u64(sections, HOOK_SECTION, "offline_spool_cap_bytes")?,
        offline_ingest_cadence_s: req_u64(sections, HOOK_SECTION, "offline_ingest_cadence_s")?,
        offline_ingest_records_per_lock: req_usize(
            sections,
            HOOK_SECTION,
            "offline_ingest_records_per_lock",
        )?,
        offline_ingest_records_per_pass: req_usize(
            sections,
            HOOK_SECTION,
            "offline_ingest_records_per_pass",
        )?,
        offline_ingest_max_buckets_per_pass: req_usize(
            sections,
            HOOK_SECTION,
            "offline_ingest_max_buckets_per_pass",
        )?,
        offline_ingest_max_buckets_per_owner: req_usize(
            sections,
            HOOK_SECTION,
            "offline_ingest_max_buckets_per_owner",
        )?,
        offline_ingest_max_scan_entries: req_usize(
            sections,
            HOOK_SECTION,
            "offline_ingest_max_scan_entries",
        )?,
        offline_ingest_pass_budget_ms: req_u64(
            sections,
            HOOK_SECTION,
            "offline_ingest_pass_budget_ms",
        )?,
        offline_fallback_alloc_rounds: req_usize(
            sections,
            HOOK_SECTION,
            "offline_fallback_alloc_rounds",
        )?,
        offline_bucket_pointer_max_bytes: req_u64(
            sections,
            HOOK_SECTION,
            "offline_bucket_pointer_max_bytes",
        )?,
        offline_write_max_attempts: req_usize(
            sections,
            HOOK_SECTION,
            "offline_write_max_attempts",
        )?,
        offline_lock_timeout_ms: req_u64(sections, HOOK_SECTION, "offline_lock_timeout_ms")?,
        offline_lock_poll_ms: req_u64(sections, HOOK_SECTION, "offline_lock_poll_ms")?,
        browser_field_max_bytes: req_usize(sections, HOOK_SECTION, "browser_field_max_bytes")?,
        browser_url_path_max_bytes: req_usize(
            sections,
            HOOK_SECTION,
            "browser_url_path_max_bytes",
        )?,
        browser_list_max_items: req_usize(sections, HOOK_SECTION, "browser_list_max_items")?,
        browser_event_dedup_max: req_usize(sections, HOOK_SECTION, "browser_event_dedup_max")?,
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
    if !(1..=MAX_INGEST_CADENCE_S).contains(&limits.offline_ingest_cadence_s) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_cadence_s"),
            reason: format!("must be in 1..={MAX_INGEST_CADENCE_S}"),
        });
    }
    if !(1..=MAX_INGEST_RECORDS_PER_LOCK).contains(&limits.offline_ingest_records_per_lock) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_records_per_lock"),
            reason: format!("must be in 1..={MAX_INGEST_RECORDS_PER_LOCK}"),
        });
    }
    if !(limits.offline_ingest_records_per_lock..=MAX_INGEST_RECORDS_PER_PASS)
        .contains(&limits.offline_ingest_records_per_pass)
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_records_per_pass"),
            reason: format!(
                "must be in offline_ingest_records_per_lock..={MAX_INGEST_RECORDS_PER_PASS}"
            ),
        });
    }
    if !(1..=MAX_INGEST_BUCKETS_PER_PASS).contains(&limits.offline_ingest_max_buckets_per_pass) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_max_buckets_per_pass"),
            reason: format!("must be in 1..={MAX_INGEST_BUCKETS_PER_PASS}"),
        });
    }
    if !(1..=MAX_INGEST_BUCKETS_PER_OWNER).contains(&limits.offline_ingest_max_buckets_per_owner) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_max_buckets_per_owner"),
            reason: format!("must be in 1..={MAX_INGEST_BUCKETS_PER_OWNER}"),
        });
    }
    if !(1..=MAX_INGEST_SCAN_ENTRIES).contains(&limits.offline_ingest_max_scan_entries) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_max_scan_entries"),
            reason: format!("must be in 1..={MAX_INGEST_SCAN_ENTRIES}"),
        });
    }
    if !(1..=MAX_INGEST_PASS_BUDGET_MS).contains(&limits.offline_ingest_pass_budget_ms) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_ingest_pass_budget_ms"),
            reason: format!("must be in 1..={MAX_INGEST_PASS_BUDGET_MS}"),
        });
    }
    if !(1..=MAX_FALLBACK_ALLOC_ROUNDS).contains(&limits.offline_fallback_alloc_rounds) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_fallback_alloc_rounds"),
            reason: format!("must be in 1..={MAX_FALLBACK_ALLOC_ROUNDS}"),
        });
    }
    if !(MIN_BUCKET_POINTER_MAX_BYTES..=MAX_BUCKET_POINTER_MAX_BYTES)
        .contains(&limits.offline_bucket_pointer_max_bytes)
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_bucket_pointer_max_bytes"),
            reason: format!(
                "must be in {MIN_BUCKET_POINTER_MAX_BYTES}..={MAX_BUCKET_POINTER_MAX_BYTES}"
            ),
        });
    }
    if !(1..=MAX_WRITE_ATTEMPTS).contains(&limits.offline_write_max_attempts) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_write_max_attempts"),
            reason: format!("must be in 1..={MAX_WRITE_ATTEMPTS}"),
        });
    }
    if !(1..=MAX_OFFLINE_LOCK_TIMEOUT_MS).contains(&limits.offline_lock_timeout_ms) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_lock_timeout_ms"),
            reason: format!("must be in 1..={MAX_OFFLINE_LOCK_TIMEOUT_MS}"),
        });
    }
    if !(1..=limits.offline_lock_timeout_ms).contains(&limits.offline_lock_poll_ms) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.offline_lock_poll_ms"),
            reason: "must be in 1..=offline_lock_timeout_ms".to_string(),
        });
    }
    if !(MIN_BROWSER_FIELD_MAX_BYTES..=MAX_BROWSER_FIELD_MAX_BYTES)
        .contains(&limits.browser_field_max_bytes)
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.browser_field_max_bytes"),
            reason: format!(
                "must be in {MIN_BROWSER_FIELD_MAX_BYTES}..={MAX_BROWSER_FIELD_MAX_BYTES}"
            ),
        });
    }
    if !(MIN_BROWSER_URL_PATH_MAX_BYTES..=MAX_BROWSER_URL_PATH_MAX_BYTES)
        .contains(&limits.browser_url_path_max_bytes)
    {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.browser_url_path_max_bytes"),
            reason: format!(
                "must be in {MIN_BROWSER_URL_PATH_MAX_BYTES}..={MAX_BROWSER_URL_PATH_MAX_BYTES}"
            ),
        });
    }
    if !(1..=MAX_BROWSER_LIST_ITEMS).contains(&limits.browser_list_max_items) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.browser_list_max_items"),
            reason: format!("must be in 1..={MAX_BROWSER_LIST_ITEMS}"),
        });
    }
    if !(1..=MAX_BROWSER_EVENT_DEDUP).contains(&limits.browser_event_dedup_max) {
        return Err(LimitsError::InvalidBound {
            key: format!("{HOOK_SECTION}.browser_event_dedup_max"),
            reason: format!("must be in 1..={MAX_BROWSER_EVENT_DEDUP}"),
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
            offline_ingest_cadence_s: 30,
            offline_ingest_records_per_lock: 256,
            offline_ingest_records_per_pass: 4096,
            offline_ingest_max_buckets_per_pass: 64,
            offline_ingest_max_buckets_per_owner: 4,
            offline_ingest_max_scan_entries: 1024,
            offline_ingest_pass_budget_ms: 2000,
            offline_fallback_alloc_rounds: 8,
            offline_bucket_pointer_max_bytes: 256,
            offline_write_max_attempts: 2,
            offline_lock_timeout_ms: 50,
            offline_lock_poll_ms: 5,
            browser_field_max_bytes: 512,
            browser_url_path_max_bytes: 4096,
            browser_list_max_items: 64,
            browser_event_dedup_max: 4096,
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
            EndpointHookLimits {
                offline_ingest_cadence_s: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_ingest_records_per_lock: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_ingest_records_per_pass: 255,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_ingest_max_buckets_per_pass: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_ingest_max_buckets_per_owner: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_ingest_max_scan_entries: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_ingest_pass_budget_ms: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_fallback_alloc_rounds: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_bucket_pointer_max_bytes: MIN_BUCKET_POINTER_MAX_BYTES - 1,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_write_max_attempts: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_lock_timeout_ms: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_lock_timeout_ms: MAX_OFFLINE_LOCK_TIMEOUT_MS + 1,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_lock_poll_ms: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                offline_lock_poll_ms: 51,
                ..ok.clone()
            },
            EndpointHookLimits {
                browser_field_max_bytes: MIN_BROWSER_FIELD_MAX_BYTES - 1,
                ..ok.clone()
            },
            EndpointHookLimits {
                browser_url_path_max_bytes: MIN_BROWSER_URL_PATH_MAX_BYTES - 1,
                ..ok.clone()
            },
            EndpointHookLimits {
                browser_list_max_items: 0,
                ..ok.clone()
            },
            EndpointHookLimits {
                browser_event_dedup_max: 0,
                ..ok.clone()
            },
        ] {
            assert!(validate_hook(&bad).is_err(), "{bad:?}");
        }
    }
}
