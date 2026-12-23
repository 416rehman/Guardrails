// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a feed reader's call does, whichever surface it arrives on: bound the request, read the
//! organisation's page off the async runtime, and for `Follow` wait for the next record.

use std::collections::BTreeMap;
use std::time::Duration;

use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_proto::common::ErrorClass;
use tokio::time::Instant;

use super::reader::{FeedPage, FeedReadError, ReadSpec, read_page};
use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_PAGE_TOKEN_INVALID,
    CODE_API_RATE_LIMITED, ConnectCode,
};
use crate::store::device_credentials::forbidden;
use crate::store::operations::WaitAllowance;
use crate::store::outbox::OutboxWorker;
use crate::store::{AppState, OutboxMode};

/// A reader's request as it arrives; zero means "not given" for every number.
pub(crate) struct FeedRequest {
    pub(crate) cursor: String,
    pub(crate) limit: u32,
    pub(crate) streams: Vec<String>,
    pub(crate) occurred_from_ms: i64,
    pub(crate) occurred_until_ms: i64,
}

impl AppState {
    pub(crate) async fn read_feed(
        &self,
        auth: &AuthContext,
        request: FeedRequest,
    ) -> Result<FeedPage, ApiError> {
        let (org, spec) = self.feed_spec(auth, request)?;
        self.read_feed_page(&org, spec).await
    }

    /// Returns what `read_feed` would, but when there is nothing yet waits up to `timeout_ms`
    /// (the server maximum when 0 or more) for the next record.
    pub(crate) async fn follow_feed(
        &self,
        auth: &AuthContext,
        request: FeedRequest,
        timeout_ms: u32,
    ) -> Result<FeedPage, ApiError> {
        let integrations = &self.limits.server.integrations;
        let _slot = self
            .feed
            .follow_slots()
            .acquire(auth, WaitAllowance::for_feed(integrations))
            .ok_or_else(too_many_follows)?;
        let longest = integrations.feed_follow_wait_max_ms;
        let wait = match u64::from(timeout_ms) {
            0 => longest,
            asked => asked.min(longest),
        };
        let started = Instant::now();
        let deadline = started
            .checked_add(Duration::from_millis(wait))
            .unwrap_or(started);
        let (org, mut spec) = self.feed_spec(auth, request)?;
        loop {
            let appended = self.feed.appended();
            let mut notified = std::pin::pin!(appended.notified());
            notified.as_mut().enable();
            let page = self.read_feed_page(&org, spec.clone()).await?;
            if !page.records.is_empty() || !page.gaps.is_empty() || Instant::now() >= deadline {
                return Ok(page);
            }
            spec.cursor = page.next_cursor;
            tokio::select! {
                () = &mut notified => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    fn feed_spec(
        &self,
        auth: &AuthContext,
        request: FeedRequest,
    ) -> Result<(OrgId, ReadSpec), ApiError> {
        if auth.plane != AuthPlane::Console {
            return Err(ApiError::from_coded(forbidden(
                "The event feed is served on the organisation's Console only.",
            )));
        }
        if !self.outbox_mode().supports_live_feed() {
            return Err(feed_unavailable(self.outbox_mode()));
        }
        let org = OrgId::new(auth.tenant_id.as_str()).map_err(|_| {
            bad_request(
                "NO_ORGANISATION",
                "The caller names no organisation.",
                "Sign in to an organisation before reading the event feed.",
            )
        })?;
        let integrations = &self.limits.server.integrations;
        let limit = match request.limit {
            0 => integrations.feed_read_page_default,
            asked => asked.min(integrations.feed_read_page_max),
        };
        let spec = ReadSpec {
            cursor: request.cursor,
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            streams: request.streams,
            occurred_from_ms: time_bound("occurred_from_ms", request.occurred_from_ms)?,
            occurred_until_ms: time_bound("occurred_until_ms", request.occurred_until_ms)?,
        };
        Ok((org, spec))
    }

    async fn read_feed_page(&self, org: &OrgId, spec: ReadSpec) -> Result<FeedPage, ApiError> {
        let worker = OutboxWorker::for_app_state(self).map_err(ApiError::from_coded)?;
        let store = std::sync::Arc::clone(&worker.store);
        let reader_org = org.clone();
        let page = tokio::task::spawn_blocking(move || read_page(&store, &reader_org, &spec))
            .await
            .map_err(|_| {
                ApiError::from_coded(CodedError::new(
                    grdr_model::error::CODE_STORE_IO,
                    "The feed read did not finish.",
                    "Retry the read.",
                ))
            })?
            .map_err(read_error)?;
        Ok(page)
    }
}

fn time_bound(field: &str, value: i64) -> Result<Option<i64>, ApiError> {
    match value {
        0 => Ok(None),
        ms if ms > 0 => Ok(Some(ms)),
        _ => Err(bad_request(
            "INVALID_FEED_TIME",
            format!("{field} must be a Unix time in milliseconds."),
            "Send a positive number, or 0 for no bound.",
        )),
    }
}

fn read_error(err: FeedReadError) -> ApiError {
    match err {
        FeedReadError::InvalidCursor => ApiError::invalid_argument(
            CODE_API_PAGE_TOKEN_INVALID,
            "INVALID_FEED_CURSOR",
            "The cursor is not one this organisation's feed issued.",
            "Send the next_cursor of an earlier response, or no cursor to start at the oldest record kept.",
        ),
        FeedReadError::UnknownStream(name) => bad_request(
            "UNKNOWN_FEED_STREAM",
            format!(
                "`{}` is not an event stream.",
                grdr_strings::sanitize_untrusted_text(&name)
            ),
            "Name streams such as finding, approval, decision or audit, or none for all.",
        ),
        FeedReadError::Store(coded) => ApiError::from_coded(coded),
    }
}

fn bad_request(reason: &str, message: impl Into<String>, fix: impl Into<String>) -> ApiError {
    ApiError::invalid_argument(CODE_API_BAD_REQUEST, reason, message, fix)
}

fn feed_unavailable(mode: OutboxMode) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_API_BAD_REQUEST.into(),
        reason: "FEED_UNAVAILABLE".into(),
        class: ErrorClass::Validation,
        message: format!(
            "This server keeps no event feed with its {} outbox.",
            mode.status()
        ),
        fix: "Run the server with local storage to serve the feed.".into(),
        metadata: BTreeMap::new(),
    })
}

fn too_many_follows() -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::ResourceExhausted,
        grdr_code: CODE_API_RATE_LIMITED.into(),
        reason: "TOO_MANY_FEED_FOLLOWS".into(),
        class: ErrorClass::RateLimit,
        message: "Too many Follow calls are open for this principal or organisation.".into(),
        fix: "Let an open Follow finish, or read the feed with Read.".into(),
        metadata: BTreeMap::new(),
    })
}
