// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Activity reads: one engine answers every read over an
//! [`ActivitySource`], so the server and the local console give the same rows and Coverage.

mod encoded;
mod error;
mod lens;
mod plan;
mod read_aggregate;
mod read_compare;
mod read_events;
mod read_sessions;
mod registry;
mod row;
mod snapshot;
mod source;
mod template;

pub use encoded::read_encoded;
pub use error::{
    ActivityError, ActivityErrorKind, CODE_ACTIVITY_BUSY, CODE_ACTIVITY_CONTENT_GRANT,
    CODE_ACTIVITY_CONTENT_REFUSED, CODE_ACTIVITY_INVALID_FIELD, CODE_ACTIVITY_INVALID_FILTER,
    CODE_ACTIVITY_INVALID_LENS, CODE_ACTIVITY_NOT_FOUND, CODE_ACTIVITY_PERSON_REFUSED,
    CODE_ACTIVITY_SOURCE, CODE_ACTIVITY_TOO_LARGE, CODE_ACTIVITY_UNAVAILABLE,
};
pub use lens::{ResolvedLens, TimeWindow, resolve_lens};
pub use plan::{FieldUse, check_field_use};
pub use read_aggregate::{aggregate_events, get_facet_counts};
pub use read_compare::{compare_events, list_event_patterns};
pub use read_events::{get_event, search_events, suggest_values, tail_events};
pub use read_sessions::{get_session_summary, list_session_events, session_match_counts};
pub use registry::{FieldCapability, RegistryField, activity_schema, filter_specs, registry};
pub use row::{ActivityRow, RowValue, receipt_event_id, row_from_receipt};
pub use snapshot::{SnapshotRecords, SnapshotSource};
pub use source::{
    ActivityContext, ActivitySource, Capability, EventDetail, ReadAudience, ReadPrivacy, RollupRow,
    ScanRequest, in_exact_stratum, keep_in_sample,
};
pub use template::target_template;

#[cfg(test)]
mod privacy_tests;
#[cfg(test)]
mod tests;
