// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use super::activity_lens::{
    ActivityEvent, EventCursor, Lens, measure_serde, page_direction_serde,
    session_marker_kind_serde,
};
use crate::common::{Coverage, DecisionReceipt, RevisionMeta, SessionSummary, verdict_serde};

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SearchEventsRequest {
    #[prost(message, optional, tag = "1")]
    pub lens: Option<Lens>,
    #[prost(string, tag = "2")]
    #[serde(alias = "order_by")]
    pub order_by: String,
    #[prost(uint32, tag = "3")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(message, optional, tag = "4")]
    pub after: Option<EventCursor>,
    #[prost(string, tag = "5")]
    #[serde(alias = "jump_to")]
    pub jump_to: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SearchEventsResponse {
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<ActivityEvent>,
    #[prost(message, optional, tag = "2")]
    pub next: Option<EventCursor>,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "total_size_estimate")]
    pub total_size_estimate: u64,
    #[prost(message, optional, tag = "4")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "5")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MeasureValue {
    #[prost(enumeration = "super::activity_lens::Measure", tag = "1")]
    #[serde(with = "measure_serde")]
    pub measure: i32,
    #[prost(uint64, tag = "2")]
    pub value: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AggregateRow {
    #[prost(string, tag = "1")]
    #[serde(alias = "bucket_start")]
    pub bucket_start: String,
    #[prost(string, repeated, tag = "2")]
    pub key: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub values: Vec<MeasureValue>,
    #[prost(bool, tag = "4")]
    pub suppressed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Oneof, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AggregateBucketing {
    #[prost(uint64, tag = "2")]
    IntervalSeconds(u64),
    #[prost(uint32, tag = "3")]
    AutoBuckets(u32),
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AggregateEventsRequest {
    #[prost(message, optional, tag = "1")]
    pub lens: Option<Lens>,
    #[prost(oneof = "AggregateBucketing", tags = "2, 3")]
    pub bucketing: Option<AggregateBucketing>,
    #[prost(string, repeated, tag = "4")]
    #[serde(alias = "group_by")]
    pub group_by: Vec<String>,
    #[prost(enumeration = "super::activity_lens::Measure", repeated, tag = "5")]
    #[serde(with = "measure_serde::vec")]
    pub measures: Vec<i32>,
    #[prost(uint32, tag = "6")]
    #[serde(alias = "top_k")]
    pub top_k: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AggregateEventsResponse {
    #[prost(message, repeated, tag = "1")]
    pub rows: Vec<AggregateRow>,
    #[prost(message, repeated, tag = "2")]
    pub totals: Vec<AggregateRow>,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "interval_seconds")]
    pub interval_seconds: u64,
    #[prost(message, optional, tag = "4")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "5")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FacetValue {
    #[prost(string, tag = "1")]
    pub value: String,
    #[prost(uint64, tag = "2")]
    pub count: u64,
    #[prost(bool, tag = "3")]
    pub suppressed: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FacetCounts {
    #[prost(string, tag = "1")]
    pub field: String,
    #[prost(message, repeated, tag = "2")]
    pub values: Vec<FacetValue>,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "other_count")]
    pub other_count: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetFacetCountsRequest {
    #[prost(message, optional, tag = "1")]
    pub lens: Option<Lens>,
    #[prost(string, repeated, tag = "2")]
    pub facets: Vec<String>,
    #[prost(uint32, tag = "3")]
    #[serde(alias = "top_k")]
    pub top_k: u32,
    #[prost(bool, tag = "4")]
    #[serde(alias = "exclude_own")]
    pub exclude_own: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetFacetCountsResponse {
    #[prost(message, repeated, tag = "1")]
    pub facets: Vec<FacetCounts>,
    #[prost(message, optional, tag = "2")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ValueShare {
    #[prost(string, tag = "1")]
    pub value: String,
    #[prost(uint64, tag = "2")]
    #[serde(alias = "selection_count")]
    pub selection_count: u64,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "baseline_count")]
    pub baseline_count: u64,
    #[prost(uint32, tag = "4")]
    #[serde(alias = "selection_ppm")]
    pub selection_ppm: u32,
    #[prost(uint32, tag = "5")]
    #[serde(alias = "baseline_ppm")]
    pub baseline_ppm: u32,
    #[prost(bool, tag = "6")]
    pub suppressed: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DimensionComparison {
    #[prost(string, tag = "1")]
    pub field: String,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "divergence_ppm")]
    pub divergence_ppm: u32,
    #[prost(message, repeated, tag = "3")]
    pub values: Vec<ValueShare>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompareEventsRequest {
    #[prost(message, optional, tag = "1")]
    pub selection: Option<Lens>,
    #[prost(message, optional, tag = "2")]
    pub baseline: Option<Lens>,
    #[prost(string, repeated, tag = "3")]
    pub dimensions: Vec<String>,
    #[prost(uint32, tag = "4")]
    #[serde(alias = "top_k")]
    pub top_k: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompareEventsResponse {
    #[prost(message, repeated, tag = "1")]
    pub dimensions: Vec<DimensionComparison>,
    #[prost(uint64, tag = "2")]
    #[serde(alias = "selection_total")]
    pub selection_total: u64,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "baseline_total")]
    pub baseline_total: u64,
    #[prost(message, optional, tag = "4")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "5")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VerdictCount {
    #[prost(enumeration = "crate::common::Verdict", tag = "1")]
    #[serde(with = "verdict_serde")]
    pub verdict: i32,
    #[prost(uint64, tag = "2")]
    pub count: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EventPattern {
    #[prost(string, tag = "1")]
    pub template: String,
    #[prost(uint64, tag = "2")]
    pub count: u64,
    #[prost(message, repeated, tag = "3")]
    #[serde(alias = "verdict_mix")]
    pub verdict_mix: Vec<VerdictCount>,
    #[prost(uint64, tag = "4")]
    #[serde(alias = "watch_hits")]
    pub watch_hits: u64,
    #[prost(string, tag = "5")]
    #[serde(alias = "first_seen")]
    pub first_seen: String,
    #[prost(string, tag = "6")]
    #[serde(alias = "last_seen")]
    pub last_seen: String,
    #[prost(uint64, repeated, tag = "7")]
    pub sparkline: Vec<u64>,
    #[prost(bool, tag = "8")]
    pub suppressed: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListEventPatternsRequest {
    #[prost(message, optional, tag = "1")]
    pub lens: Option<Lens>,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "top_k")]
    pub top_k: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListEventPatternsResponse {
    #[prost(message, repeated, tag = "1")]
    pub patterns: Vec<EventPattern>,
    #[prost(message, optional, tag = "2")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TurnIndexEntry {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "turn_index")]
    pub turn_index: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "first_event_time")]
    pub first_event_time: String,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "event_count")]
    pub event_count: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionMarker {
    #[prost(enumeration = "super::activity_lens::SessionMarkerKind", tag = "1")]
    #[serde(with = "session_marker_kind_serde")]
    pub kind: i32,
    #[prost(string, tag = "2")]
    pub time: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "event_id")]
    pub event_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetSessionSummaryRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetSessionSummaryResponse {
    #[prost(message, optional, tag = "1")]
    pub session: Option<SessionSummary>,
    #[prost(message, repeated, tag = "2")]
    pub turns: Vec<TurnIndexEntry>,
    #[prost(message, repeated, tag = "3")]
    pub verdicts: Vec<VerdictCount>,
    #[prost(message, repeated, tag = "4")]
    pub markers: Vec<SessionMarker>,
    #[prost(string, tag = "5")]
    #[serde(alias = "start_time")]
    pub start_time: String,
    #[prost(string, tag = "6")]
    #[serde(alias = "end_time")]
    pub end_time: String,
    #[prost(message, optional, tag = "7")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "8")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Oneof, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionEventsAnchor {
    #[prost(string, tag = "3")]
    EventId(String),
    #[prost(uint32, tag = "4")]
    TurnIndex(u32),
    #[prost(string, tag = "5")]
    Time(String),
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSessionEventsRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "2")]
    pub lens: Option<Lens>,
    #[prost(oneof = "SessionEventsAnchor", tags = "3, 4, 5")]
    pub anchor: Option<SessionEventsAnchor>,
    #[prost(enumeration = "super::activity_lens::PageDirection", tag = "6")]
    #[serde(with = "page_direction_serde")]
    pub direction: i32,
    #[prost(uint32, tag = "7")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSessionEventsResponse {
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<ActivityEvent>,
    #[prost(message, optional, tag = "2")]
    pub before: Option<EventCursor>,
    #[prost(message, optional, tag = "3")]
    pub after: Option<EventCursor>,
    #[prost(message, optional, tag = "4")]
    pub coverage: Option<Coverage>,
    #[prost(message, optional, tag = "5")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetEventRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(bool, tag = "2")]
    #[serde(alias = "include_content")]
    pub include_content: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetEventResponse {
    #[prost(message, optional, tag = "1")]
    pub event: Option<ActivityEvent>,
    #[prost(message, optional, tag = "2")]
    pub receipt: Option<DecisionReceipt>,
    #[prost(string, tag = "3")]
    #[serde(alias = "previous_event_id")]
    pub previous_event_id: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "next_event_id")]
    pub next_event_id: String,
    #[prost(message, optional, tag = "5")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SuggestValuesRequest {
    #[prost(string, tag = "1")]
    pub field: String,
    #[prost(string, tag = "2")]
    pub prefix: String,
    #[prost(message, optional, tag = "3")]
    pub lens: Option<Lens>,
    #[prost(uint32, tag = "4")]
    pub limit: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SuggestValuesResponse {
    #[prost(string, repeated, tag = "1")]
    pub values: Vec<String>,
    #[prost(message, optional, tag = "2")]
    pub coverage: Option<Coverage>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TailEventsRequest {
    #[prost(message, optional, tag = "1")]
    pub lens: Option<Lens>,
    #[prost(message, optional, tag = "2")]
    pub since: Option<EventCursor>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TailEventsResponse {
    #[prost(message, optional, tag = "1")]
    pub head: Option<EventCursor>,
    #[prost(uint64, tag = "2")]
    #[serde(alias = "new_count")]
    pub new_count: u64,
    #[prost(uint32, tag = "3")]
    #[serde(alias = "min_interval_ms")]
    pub min_interval_ms: u32,
    #[prost(message, optional, tag = "4")]
    pub revision: Option<RevisionMeta>,
}
