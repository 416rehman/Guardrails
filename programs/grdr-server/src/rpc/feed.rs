// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr.api.feed.v1alpha1.FeedService`: the organisation's event feed for a partner's own system,
//! read from a cursor.

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use axum::routing::get;
use grdr_proto::api::feed::{FollowRequest, FollowResponse, ReadRequest, ReadResponse};

use crate::feed::{FeedPage, FeedRequest};
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;

const READ_PATH: &str = "/grdr.api.feed.v1alpha1.FeedService/Read";
const FOLLOW_PATH: &str = "/grdr.api.feed.v1alpha1.FeedService/Follow";

pub async fn read(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        READ_PATH,
        state,
        request,
        |state, auth, req: ReadRequest| async move {
            let page = state
                .read_feed(
                    &auth,
                    FeedRequest {
                        cursor: req.cursor,
                        limit: req.limit,
                        streams: req.streams,
                        occurred_from_ms: req.occurred_from_ms,
                        occurred_until_ms: req.occurred_until_ms,
                    },
                )
                .await?;
            let FeedPage {
                records,
                next_cursor,
                has_more,
                gaps,
            } = page;
            Ok((
                ReadResponse {
                    records,
                    next_cursor,
                    has_more,
                    gaps,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn follow(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        FOLLOW_PATH,
        state,
        request,
        |state, auth, req: FollowRequest| async move {
            let page = state
                .follow_feed(
                    &auth,
                    FeedRequest {
                        cursor: req.cursor,
                        limit: req.limit,
                        streams: req.streams,
                        occurred_from_ms: 0,
                        occurred_until_ms: 0,
                    },
                    req.timeout_ms,
                )
                .await?;
            let FeedPage {
                records,
                next_cursor,
                has_more,
                gaps,
            } = page;
            Ok((
                FollowResponse {
                    records,
                    next_cursor,
                    has_more,
                    gaps,
                },
                None,
            ))
        },
    )
    .await
}

/// The service's Connect routes; the console listener mounts them behind its authentication.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(READ_PATH, get(read).post(read))
        .route(FOLLOW_PATH, get(follow).post(follow))
}
