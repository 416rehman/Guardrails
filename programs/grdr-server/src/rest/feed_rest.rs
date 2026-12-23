// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `GET /v1/feed`: the event feed over REST. It is the `FeedService` `Read` and `Follow` calls
//! with their fields as query parameters: `wait_ms` turns a read into a follow.

use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::response::{IntoResponse, Response};
use grdr_proto::api::feed::ReadResponse;
use serde::Deserialize;

use crate::auth::AuthContext;
use crate::feed::{FeedPage, FeedRequest};
use crate::store::AppState;

use super::super::gitops::api_error_json_response;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct FeedQuery {
    cursor: String,
    limit: u32,
    /// Stream names separated by commas; none means all of them.
    streams: String,
    occurred_from_ms: i64,
    occurred_until_ms: i64,
    wait_ms: u32,
}

pub async fn read_event_feed(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<FeedQuery>,
) -> Response {
    let wait_ms = query.wait_ms;
    let request = FeedRequest {
        cursor: query.cursor,
        limit: query.limit,
        streams: query
            .streams
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
        occurred_from_ms: query.occurred_from_ms,
        occurred_until_ms: query.occurred_until_ms,
    };
    let page = if wait_ms == 0 {
        state.read_feed(&auth, request).await
    } else {
        state.follow_feed(&auth, request, wait_ms).await
    };
    match page {
        Ok(FeedPage {
            records,
            next_cursor,
            has_more,
            gaps,
        }) => Json(ReadResponse {
            records,
            next_cursor,
            has_more,
            gaps,
        })
        .into_response(),
        Err(err) => api_error_json_response(&err),
    }
}
