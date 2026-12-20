// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, Uri, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use futures_util::StreamExt as _;
use grdr_proto::common::ErrorClass;

use super::declaration::{ListenerRole, Tier};
use super::selection::Selection;
use super::tiers::{
    Admitted, CODE_TIER_HANDLER_FAILED, CODE_TIER_SATURATED, Refusal, TierRuntimes,
};
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{
    ApiError, ApiErrorInner, ConnectCode, WireEncoding, encode_connect_error,
};

pub(crate) const CODE_TARGET_NOT_SERVED: &str = "GRDR-TARGET-0001";

/// The target layer of the process: which targets it runs, and the tier runtimes when it holds
/// every tier.
#[derive(Clone)]
pub(crate) struct TargetLayers {
    selection: Arc<Selection>,
    tiers: Option<Arc<TierRuntimes>>,
}

#[derive(Clone)]
struct TargetLayer {
    layers: TargetLayers,
    listener: ListenerRole,
}

/// What an answer to a refused request needs from the request it refuses.
struct Asked {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
}

impl TargetLayers {
    pub(crate) fn new(selection: Arc<Selection>, tiers: Option<Arc<TierRuntimes>>) -> Self {
        Self { selection, tiers }
    }

    /// Wraps a listener's router so each request is served by the target that owns it.
    pub(crate) fn wrap(&self, router: Router, listener: ListenerRole) -> Router {
        let state = TargetLayer {
            layers: self.clone(),
            listener,
        };
        router.layer(middleware::from_fn_with_state(state, serve_owned_requests))
    }
}

/// Serves a request only when this process runs the target that owns its path, and in a
/// process that holds every tier runs the request on the owning target's tier.
async fn serve_owned_requests(
    State(layer): State<TargetLayer>,
    request: Request,
    next: Next,
) -> Response {
    let Some(owner) = layer
        .layers
        .selection
        .table()
        .owner_of(layer.listener, request.uri().path())
    else {
        return next.run(request).await;
    };
    if !layer.layers.selection.runs(owner) {
        return refuse(&Asked::of(&request), not_served(&owner.name));
    }
    match &layer.layers.tiers {
        Some(tiers) => run_on_tier(tiers, owner.tier, request, next).await,
        None => next.run(request).await,
    }
}

async fn run_on_tier(tiers: &TierRuntimes, tier: Tier, request: Request, next: Next) -> Response {
    let asked = Asked::of(&request);
    let initial = declared_body_bytes(request.headers());
    let admitted = match tiers.admit(tier, initial).await {
        Ok(admitted) => Arc::new(admitted),
        Err(refusal) => return refuse(&asked, saturated(refusal)),
    };
    let request = meter_request_body(request, Arc::clone(&admitted), initial);
    let task = tiers.spawn(tier, async move {
        let response = next.run(request).await;
        drop(admitted);
        response
    });
    let Some(task) = task else {
        return refuse(
            &asked,
            saturated(Refusal::Saturated {
                tier,
                retry_after_secs: tiers.retry_after_secs(tier),
            }),
        );
    };
    match task.finish().await {
        Ok(response) => response,
        Err(_) => refuse(&asked, handler_failed()),
    }
}

fn meter_request_body(request: Request, admitted: Arc<Admitted>, reserved: u64) -> Request {
    let (parts, body) = request.into_parts();
    let metered = Body::from_stream(futures_util::stream::unfold(
        (body.into_data_stream(), admitted, 0u64, reserved),
        |(mut stream, admitted, mut seen, mut reserved)| async move {
            let item = stream.next().await?;
            match item {
                Ok(chunk) => {
                    let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                    seen = seen.saturating_add(len);
                    if seen > reserved {
                        let extra = seen.saturating_sub(reserved);
                        if admitted.reserve_additional(extra).is_err() {
                            return Some((
                                Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "request body exceeds tier memory budget",
                                )),
                                (stream, admitted, seen, reserved),
                            ));
                        }
                        reserved = seen;
                    }
                    Some((Ok(chunk), (stream, admitted, seen, reserved)))
                }
                Err(err) => Some((
                    Err(io::Error::other(err)),
                    (stream, admitted, seen, reserved),
                )),
            }
        },
    ));
    Request::from_parts(parts, metered)
}

fn declared_body_bytes(headers: &HeaderMap) -> u64 {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

impl Asked {
    fn of(request: &Request) -> Self {
        Self {
            method: request.method().clone(),
            uri: request.uri().clone(),
            headers: request.headers().clone(),
        }
    }
}

fn refuse(asked: &Asked, err: ApiError) -> Response {
    let encoding =
        negotiate_encoding(&asked.method, &asked.headers, &asked.uri).unwrap_or(WireEncoding::Json);
    encode_connect_error(encoding, &extract_request_id(&asked.headers), &err)
}

fn not_served(target: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: CODE_TARGET_NOT_SERVED.into(),
        reason: "TARGET_NOT_SERVED".into(),
        class: ErrorClass::NotFound,
        message: "This server process does not serve that method.".into(),
        fix: "Send the request to a process that runs the owning target.".into(),
        metadata: BTreeMap::from([("target".to_owned(), target.to_owned())]),
    })
}

fn saturated(refusal: Refusal) -> ApiError {
    match refusal {
        Refusal::Saturated {
            tier,
            retry_after_secs,
        } => ApiError::new(ApiErrorInner {
            code: ConnectCode::Unavailable,
            grdr_code: CODE_TIER_SATURATED.into(),
            reason: "TIER_SATURATED".into(),
            class: ErrorClass::RateLimit,
            message: "The server is at capacity for this kind of request.".into(),
            fix: "Retry after a short delay.".into(),
            metadata: BTreeMap::from([("tier".to_owned(), tier.index().to_string())]),
        })
        .with_retry_after(retry_after_secs),
        Refusal::ExceedsBudget(tier) => ApiError::new(ApiErrorInner {
            code: ConnectCode::InvalidArgument,
            grdr_code: CODE_TIER_SATURATED.into(),
            reason: "TIER_BUDGET_EXCEEDED".into(),
            class: ErrorClass::Validation,
            message: "The request is larger than this server accepts at once.".into(),
            fix: "Reduce the request size and try again.".into(),
            metadata: BTreeMap::from([("tier".to_owned(), tier.index().to_string())]),
        }),
    }
}

fn handler_failed() -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::Internal,
        grdr_code: CODE_TIER_HANDLER_FAILED.into(),
        reason: "HANDLER_FAILED".into(),
        class: ErrorClass::Internal,
        message: "The request could not be completed.".into(),
        fix: "Retry the request; report it if it keeps failing.".into(),
        metadata: BTreeMap::new(),
    })
}
