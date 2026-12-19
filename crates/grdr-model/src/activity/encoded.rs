// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Activity reads over protobuf bytes, for transports that carry a method name and an encoded
//! request, such as the daemon's local API.

use buffa::Message;
use grdr_proto::api::activity::{
    AggregateEventsRequest, CompareEventsRequest, GetActivitySchemaRequest, GetEventRequest,
    GetFacetCountsRequest, GetSessionSummaryRequest, ListEventPatternsRequest,
    ListSessionEventsRequest, SearchEventsRequest, SuggestValuesRequest, TailEventsRequest,
};

use super::error::{ActivityError, ActivityErrorKind, CODE_ACTIVITY_INVALID_LENS};
use super::source::ActivityContext;
use super::{
    activity_schema, aggregate_events, compare_events, get_event, get_facet_counts,
    get_session_summary, list_event_patterns, list_session_events, search_events, suggest_values,
    tail_events,
};

fn decode<T: Message + Default>(bytes: &[u8]) -> Result<T, ActivityError> {
    T::decode_from_slice(bytes).map_err(|_| {
        ActivityError::invalid(
            CODE_ACTIVITY_INVALID_LENS,
            "The Activity request could not be decoded.",
            "Send the request message the method names, encoded as protobuf.",
        )
    })
}

fn run<Req, Resp>(
    ctx: &ActivityContext<'_>,
    bytes: &[u8],
    read: impl FnOnce(&ActivityContext<'_>, &Req) -> Result<Resp, ActivityError>,
) -> Result<Vec<u8>, ActivityError>
where
    Req: Message + Default,
    Resp: Message,
{
    Ok(read(ctx, &decode::<Req>(bytes)?)?.encode_to_vec())
}

/// Runs the `ActivityService` method named `method` (its short name, such as `SearchEvents`)
/// over an encoded request and returns the encoded response. Captured content is never
/// returned on this path.
pub fn read_encoded(
    ctx: &ActivityContext<'_>,
    method: &str,
    request: &[u8],
) -> Result<Vec<u8>, ActivityError> {
    match method {
        "GetActivitySchema" => run(ctx, request, |ctx, _: &GetActivitySchemaRequest| {
            activity_schema(ctx.limits.retention_secs, ctx.privacy.identity_mode)
        }),
        "SearchEvents" => run::<SearchEventsRequest, _>(ctx, request, search_events),
        "AggregateEvents" => run::<AggregateEventsRequest, _>(ctx, request, aggregate_events),
        "GetFacetCounts" => run::<GetFacetCountsRequest, _>(ctx, request, get_facet_counts),
        "CompareEvents" => run::<CompareEventsRequest, _>(ctx, request, compare_events),
        "ListEventPatterns" => {
            run::<ListEventPatternsRequest, _>(ctx, request, list_event_patterns)
        }
        "GetSessionSummary" => {
            run::<GetSessionSummaryRequest, _>(ctx, request, get_session_summary)
        }
        "ListSessionEvents" => {
            run::<ListSessionEventsRequest, _>(ctx, request, list_session_events)
        }
        "GetEvent" => run(ctx, request, |ctx, req: &GetEventRequest| {
            get_event(ctx, req, false)
        }),
        "SuggestValues" => run::<SuggestValuesRequest, _>(ctx, request, suggest_values),
        "TailEvents" => run::<TailEventsRequest, _>(ctx, request, tail_events),
        other => Err(ActivityError::new(
            ActivityErrorKind::Unavailable,
            super::error::CODE_ACTIVITY_UNAVAILABLE,
            format!("`{other}` is not an Activity read."),
            "Call one of the ActivityService methods.",
        )),
    }
}
