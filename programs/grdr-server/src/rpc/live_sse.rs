// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The live update stream every console and operator client reads: unnamed SSE messages whose
//! JSON names the topic, so a client meets a topic it does not know instead of missing it, each
//! with its cursor as the SSE id, a replay for a reconnecting client, and a `resync` event whenever the
//! client can no longer be brought up to date by replay (design/27 section 3.7).

use std::convert::Infallible;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use grdr_model::LiveEvent;
use grdr_model::live_topic::LiveTopic;
use grdr_model::proto_conv::live_event_to_proto;

use crate::auth::{AuthContext, AuthPlane, extract_query_param};
use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::store::AppState;
use crate::store::live::{LiveEnvelope, LiveGrant, LiveScope, ResumePlan};

const LAST_EVENT_ID_HEADER: &str = "last-event-id";
const LAST_EVENT_ID_QUERY: &str = "last_event_id";

/// Opens the stream a ticket was issued for. The ticket middleware has already spent the ticket
/// and left its grant on the request; a request without one never reaches the hub.
pub(crate) fn serve_ticketed_stream(
    state: AppState,
    request: &Request<Body>,
    plane: AuthPlane,
) -> Response {
    let Some(grant) = request.extensions().get::<LiveGrant>().cloned() else {
        let err = ApiError::unauthenticated(
            "A valid single-use live stream ticket is required.",
            "Request a live ticket, then open the stream with it.",
        );
        return encode_connect_error(
            WireEncoding::Json,
            &extract_request_id(request.headers()),
            &err,
        );
    };
    if grant.auth.plane != plane {
        let err = ApiError::unauthenticated(
            "The live stream ticket was issued for a different plane.",
            "Request a ticket from the plane you are opening the stream on.",
        );
        return encode_connect_error(
            WireEncoding::Json,
            &extract_request_id(request.headers()),
            &err,
        );
    }
    let last_seen = last_event_id(request);
    let stream = live_event_stream(state.clone(), grant.auth, grant.scope, last_seen);
    sse_response(&state, stream)
}

pub(crate) fn sse_response(
    state: &AppState,
    stream: impl Stream<Item = Result<Event, Infallible>> + Send + 'static,
) -> Response {
    let keepalive = Duration::from_secs(state.live.limits().keepalive_secs);
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(keepalive).text("keepalive"))
        .into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

pub(crate) fn last_event_id(request: &Request<Body>) -> Option<String> {
    let from_header = request
        .headers()
        .get(LAST_EVENT_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    from_header
        .or_else(|| {
            request
                .uri()
                .query()
                .and_then(|query| extract_query_param(query, LAST_EVENT_ID_QUERY))
        })
        .filter(|raw| !raw.trim().is_empty())
}

pub(crate) fn live_event_stream(
    state: AppState,
    auth: AuthContext,
    scope: LiveScope,
    last_seen: Option<String>,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    let subscription = state.live.subscribe(&scope, last_seen.as_deref());
    let mut high_water = subscription.latest_sequence;
    let catch_up: Vec<LiveEnvelope> = match subscription.plan {
        ResumePlan::Live => Vec::new(),
        ResumePlan::Replay(events) => events,
        ResumePlan::Resync => vec![resync_envelope(&scope, high_water)],
    };
    let readable = {
        let state = state.clone();
        let auth = auth.clone();
        let scope = scope.clone();
        move |envelope: &LiveEnvelope| may_read(&state, &auth, &scope, envelope)
    };
    let replayed = tokio_stream::iter(catch_up).filter(readable.clone()).map({
        let state = state.clone();
        move |envelope| Ok(encode(&state, &envelope))
    });
    let live = BroadcastStream::new(subscription.receiver).filter_map(move |message| {
        let envelope = match message {
            Ok(envelope) if envelope.scope == scope && envelope.event.sequence > high_water => {
                high_water = envelope.event.sequence;
                envelope
            }
            Ok(_) => return None,
            Err(BroadcastStreamRecvError::Lagged(_)) => {
                high_water = state.live.latest_sequence(&scope);
                resync_envelope(&scope, high_water)
            }
        };
        readable(&envelope).then(|| Ok(encode(&state, &envelope)))
    });
    replayed.chain(live)
}

fn may_read(
    state: &AppState,
    auth: &AuthContext,
    scope: &LiveScope,
    envelope: &LiveEnvelope,
) -> bool {
    envelope.scope == *scope
        && (envelope.event.topic == LiveTopic::Resync.wire_name()
            || crate::access::permits(state, auth, envelope.permission))
}

/// A subscriber that cannot be replayed to is told to refetch everything; its cursor moves to
/// the newest event so the next reconnect resumes from there.
fn resync_envelope(scope: &LiveScope, sequence: u64) -> LiveEnvelope {
    LiveEnvelope {
        scope: scope.clone(),
        permission: "",
        event: LiveEvent {
            id: format!("evt_resync_{sequence}"),
            topic: LiveTopic::Resync.wire_name().into(),
            summary: String::new(),
            verdict: None,
            timestamp: jiff::Timestamp::now(),
            sequence,
            organisation_id: match scope {
                LiveScope::Organisation(id) => id.clone(),
                LiveScope::Operator => String::new(),
            },
        },
    }
}

fn encode(state: &AppState, envelope: &LiveEnvelope) -> Event {
    let payload = live_event_to_proto(&envelope.event);
    let data = serde_json::to_string(&payload).unwrap_or_default();
    Event::default()
        .id(state.live.cursor(envelope.event.sequence))
        .data(data)
}
