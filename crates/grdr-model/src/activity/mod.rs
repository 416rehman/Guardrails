// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Activity reads: one engine answers every read over an
//! [`ActivitySource`], so the server and the local console give the same rows and Coverage.

#[cfg(feature = "runtime")]
mod encoded;
mod error;
#[cfg(feature = "runtime")]
mod lens;
mod plan;
#[cfg(feature = "runtime")]
mod read_aggregate;
#[cfg(feature = "runtime")]
mod read_compare;
#[cfg(feature = "runtime")]
mod read_events;
#[cfg(feature = "runtime")]
mod read_sessions;
mod registry;
#[cfg(feature = "runtime")]
mod row;
#[cfg(feature = "runtime")]
mod snapshot;
#[cfg(feature = "runtime")]
mod source;
#[cfg(feature = "runtime")]
mod template;

#[cfg(feature = "runtime")]
pub use encoded::read_encoded;
pub use error::{
    ActivityError, ActivityErrorKind, CODE_ACTIVITY_BUSY, CODE_ACTIVITY_CONTENT_GRANT,
    CODE_ACTIVITY_CONTENT_REFUSED, CODE_ACTIVITY_INVALID_FIELD, CODE_ACTIVITY_INVALID_FILTER,
    CODE_ACTIVITY_INVALID_LENS, CODE_ACTIVITY_NOT_FOUND, CODE_ACTIVITY_PERSON_REFUSED,
    CODE_ACTIVITY_SOURCE, CODE_ACTIVITY_TOO_LARGE, CODE_ACTIVITY_UNAVAILABLE,
};
#[cfg(feature = "runtime")]
pub use lens::{ResolvedLens, TimeWindow, resolve_lens};
pub use plan::{FieldUse, check_field_use};
#[cfg(feature = "runtime")]
pub use read_aggregate::{aggregate_events, get_facet_counts};
#[cfg(feature = "runtime")]
pub use read_compare::{compare_events, list_event_patterns};
#[cfg(feature = "runtime")]
pub use read_events::{get_event, search_events, suggest_values, tail_events};
#[cfg(feature = "runtime")]
pub use read_sessions::{get_session_summary, list_session_events, session_match_counts};
#[cfg(feature = "runtime")]
pub use registry::activity_schema;
pub use registry::{FieldCapability, RegistryField, filter_specs, registry};
#[cfg(feature = "runtime")]
pub use row::{ActivityRow, RowValue, receipt_event_id, row_from_receipt};
#[cfg(feature = "runtime")]
pub use snapshot::{SnapshotRecords, SnapshotSource};
#[cfg(feature = "runtime")]
pub use source::{
    ActivityContext, ActivitySource, Capability, EventDetail, ReadAudience, ReadPrivacy, RollupRow,
    ScanRequest, in_exact_stratum, keep_in_sample,
};
#[cfg(feature = "runtime")]
pub use template::target_template;

#[cfg(test)]
#[cfg(feature = "runtime")]
mod privacy_tests;
#[cfg(test)]
#[cfg(feature = "runtime")]
mod tests;
