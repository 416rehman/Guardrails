// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The method-descriptor contract every Connect RPC passes (design/23 sections 3, 12 and 13):
//! the caller's quota for the method's rate class, `Idempotency-Key` replay and `If-Match` on
//! mutations. Each stage reads only the method's descriptor and `contracts/limits.toml`, so a
//! new method inherits all of them.

use std::collections::BTreeMap;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};

use grdr_proto::common::{AuditClass, CollectionKind, ErrorClass, MethodDescriptor};
use grdr_schema::limits::LimitsConfig;

use crate::aip::revision::{scope_tag, tag_scope};
use crate::auth::AuthContext;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_IDEMPOTENCY,
    CODE_API_PRECONDITION_UNSUPPORTED, CODE_API_RATE_LIMITED, ConnectCode, WireEncoding,
};
use crate::routes::rest::idempotency::{IdempotencyCache, IdempotencyLookup, replay_response};
use crate::routes::rest::rate_limit::{RateDecision, attach_rate_limit_headers};
use crate::store::AppState;
use crate::store::kv::etag_mismatch;
use crate::store::write_revision::WriteRealm;

use super::quota::RpcQuota;

pub(crate) const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
pub(crate) const VALIDATE_ONLY_HEADER: &str = "grdr-validate-only";
pub(crate) const CONSOLE_ISSUE_LIVE_TICKET_PATH: &str =
    "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket";
pub(crate) const OPERATOR_ISSUE_LIVE_TICKET_PATH: &str =
    "/grdr.operator.v1alpha1.OperatorService/IssueLiveTicket";
const IDEMPOTENT_METHOD: &str = "POST";
const UNRECORDED_HEADER: &str = "idempotency-record-failed";

/// Single-use live tickets must never be stored in `IdempotencyCache` or HTTP caches.
pub(crate) fn is_live_ticket_rpc(path: &str) -> bool {
    matches!(
        path,
        CONSOLE_ISSUE_LIVE_TICKET_PATH | OPERATOR_ISSUE_LIVE_TICKET_PATH
    )
}

/// The Connect contract's state for one listener: its quotas and the durable replay store.
#[derive(Clone)]
pub struct RpcContract {
    quota: RpcQuota,
    idempotency: IdempotencyCache,
}

/// Where a mutating call stands with its `Idempotency-Key`.
pub(crate) enum Replay {
    /// No key, or a sensitive read whose response is never kept: the call runs once.
    Untracked,
    /// A new key: the call runs and its response is kept under the key for 24 hours.
    Record { composite: String, request: Vec<u8> },
    /// The key answered before with the same request: this is that answer.
    Stored(Response),
}

impl RpcContract {
    pub fn new(state: &AppState) -> Self {
        Self {
            quota: RpcQuota::new(),
            idempotency: IdempotencyCache::new(state.kv.clone(), state.limits.clone()),
        }
    }

    /// Operator RPC contract storing idempotency records in the separated operator KV realm.
    pub fn new_operator(state: &AppState) -> Self {
        Self {
            quota: RpcQuota::new(),
            idempotency: IdempotencyCache::new(state.operator_kv.clone(), state.limits.clone()),
        }
    }

    /// Takes one call from the principal's and the organisation's quota for the method's rate
    /// class. `Ok(None)` is a class that is never throttled; `Err` is a refusal.
    pub(crate) async fn admit(
        &self,
        limits: &LimitsConfig,
        desc: &MethodDescriptor,
        auth: &AuthContext,
    ) -> Result<Option<RateDecision>, RateDecision> {
        match self
            .quota
            .take(limits, &auth.tenant_id, &auth.principal_id, desc.rate_class)
            .await
        {
            Some(decision) if !decision.allowed => Err(decision),
            other => Ok(other),
        }
    }

    /// Looks the call's `Idempotency-Key` up. The request digest covers the wire encoding and
    /// the Protobuf encoding of the request, so JSON whitespace or field order never makes a retry
    /// differ. A sensitive read is never kept: its data would outlive the read's access record.
    /// A `no_store` call reserves the key to prevent duplicate execution without storing its body.
    pub(crate) async fn begin_replay(
        &self,
        limits: &LimitsConfig,
        auth: &AuthContext,
        desc: &MethodDescriptor,
        headers: &HeaderMap,
        encoding: WireEncoding,
        proto_request: &[u8],
    ) -> Result<Replay, ApiError> {
        let Some(raw) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
            return Ok(Replay::Untracked);
        };
        let key = valid_key(raw, limits.server.rpc.idempotency_key_max_chars)?;
        if desc.audit == AuditClass::SensitiveRead || is_live_ticket_rpc(desc.path) {
            return Ok(Replay::Untracked);
        }
        let composite = IdempotencyCache::composite_key(
            &auth.tenant_id,
            &auth.principal_id,
            IDEMPOTENT_METHOD,
            desc.path,
            key,
        );
        let mut request = encoding.content_type().as_bytes().to_vec();
        request.push(0);
        request.extend_from_slice(proto_request);
        match self
            .idempotency
            .begin(&auth.tenant_id, &composite, &request)
            .await
        {
            IdempotencyLookup::Miss => Ok(Replay::Record { composite, request }),
            IdempotencyLookup::Replay {
                status,
                content_type,
                body,
            } => Ok(Replay::Stored(replay_response(status, content_type, body))),
            IdempotencyLookup::NoStoreReplay { status } => Err(no_store_replay_error(status)),
            IdempotencyLookup::InFlight => Err(idempotency_error(
                ConnectCode::Aborted,
                "REQUEST_IN_FLIGHT",
                "Another request with the same Idempotency-Key is still running.",
                "Wait for it to finish, then retry with the same key to read its response.",
            )),
            IdempotencyLookup::PayloadConflict => Err(idempotency_error(
                ConnectCode::InvalidArgument,
                "IDEMPOTENCY_KEY_REUSED",
                "This Idempotency-Key was already used with a different request.",
                "Send a new Idempotency-Key for a different request.",
            )),
            IdempotencyLookup::QuotaExceeded => Err(idempotency_error(
                ConnectCode::ResourceExhausted,
                "IDEMPOTENCY_QUOTA_EXCEEDED",
                "Too many requests of this organisation are still awaiting completion.",
                "Retry once earlier requests finish.",
            )),
            IdempotencyLookup::Unavailable => Err(idempotency_error(
                ConnectCode::Unavailable,
                "IDEMPOTENCY_STORE_UNAVAILABLE",
                "The idempotency store could not be read; the request was not processed.",
                "Retry with the same Idempotency-Key.",
            )),
        }
    }

    /// Keeps the response under the key, records only completion for `no_store` methods so
    /// secrets are never persisted, or frees the key when the call failed before execution,
    /// failed on the server's side, or exceeded `idempotency_body_max_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_replay(
        &self,
        limits: &LimitsConfig,
        auth: &AuthContext,
        composite: &str,
        request: &[u8],
        no_store: bool,
        abort_replay: bool,
        response: Response,
    ) -> Response {
        if abort_replay || (no_store && !response.status().is_success()) {
            let freed = self.idempotency.abort(&auth.tenant_id, composite).await;
            return flag_unrecorded(response, freed.is_err());
        }
        if no_store {
            let recorded = self
                .idempotency
                .finish_no_store(
                    &auth.tenant_id,
                    composite,
                    request,
                    response.status().as_u16(),
                )
                .await;
            return flag_unrecorded(response, recorded.is_err());
        }
        let (parts, body) = response.into_parts();
        let Ok(bytes) = to_bytes(body, usize::MAX).await else {
            let _ = self.idempotency.abort(&auth.tenant_id, composite).await;
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let response = Response::from_parts(parts, Body::from(bytes.clone()));
        if bytes.len() > limits.server.rpc.idempotency_body_max_bytes {
            let _ = self.idempotency.abort(&auth.tenant_id, composite).await;
            return flag_unrecorded(response, true);
        }
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let recorded = self
            .idempotency
            .finish(
                &auth.tenant_id,
                composite,
                request,
                response.status().as_u16(),
                content_type,
                &bytes,
            )
            .await;
        flag_unrecorded(response, recorded.is_err())
    }
}

/// AIP-155: a key is printable ASCII, a UUID or another of at most
/// `server.rpc.idempotency_key_max_chars` characters.
fn valid_key(raw: &HeaderValue, max_chars: usize) -> Result<&str, ApiError> {
    raw.to_str()
        .ok()
        .map(str::trim)
        .filter(|key| !key.is_empty() && key.len() <= max_chars)
        .filter(|key| key.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| {
            idempotency_error(
                ConnectCode::InvalidArgument,
                "IDEMPOTENCY_KEY_INVALID",
                &format!(
                    "An Idempotency-Key is 1 to {max_chars} printable ASCII characters, such as a UUID."
                ),
                "Send a new UUID as the Idempotency-Key.",
            )
        })
}

pub(crate) fn rate_window_secs(limits: &LimitsConfig) -> i64 {
    i64::try_from(limits.server.rest.rate_limit_window_secs).unwrap_or(i64::MAX)
}

/// Adds the `RateLimit-Policy`, `RateLimit` and, on a refusal, `Retry-After` headers.
pub(crate) fn with_quota(
    mut response: Response,
    decision: Option<&RateDecision>,
    limits: &LimitsConfig,
) -> Response {
    if let Some(decision) = decision {
        attach_rate_limit_headers(response.headers_mut(), decision, rate_window_secs(limits));
    }
    response
}

pub(crate) fn rate_limited(decision: &RateDecision) -> ApiError {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "retry_after_seconds".to_owned(),
        decision.reset_seconds.to_string(),
    );
    metadata.insert("limit".to_owned(), decision.limit.to_string());
    ApiError::new(ApiErrorInner {
        code: ConnectCode::ResourceExhausted,
        grdr_code: CODE_API_RATE_LIMITED.into(),
        reason: decision.reason.into(),
        class: ErrorClass::RateLimit,
        message: format!(
            "Rate limit reached for this method; retry after {} seconds.",
            decision.reset_seconds
        ),
        fix: "Wait for the Retry-After interval, then retry.".into(),
        metadata,
    })
}

/// AIP-154 for a mutation: with `If-Match` it runs only while the collection it writes is at
/// the write revision the tag names. A method that writes no collection has no etag to match.
pub(crate) fn check_if_match(
    state: &AppState,
    desc: &MethodDescriptor,
    auth: &AuthContext,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    match desc.collection {
        Some(collection) => if_match_holds(
            state.write_realm(auth.plane),
            &auth.tenant_id,
            collection,
            headers,
        ),
        None if headers.contains_key(header::IF_MATCH) => Err(precondition_unsupported(desc)),
        None => Ok(()),
    }
}

/// Succeeds when the request has no `If-Match`, names `*`, or names an etag of the collection's
/// current write revision in this organisation of `realm`. The caller holds the collection's
/// write lock in that realm.
pub(crate) fn if_match_holds(
    realm: &WriteRealm,
    tenant: &str,
    collection: CollectionKind,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let Some(raw) = headers.get(header::IF_MATCH) else {
        return Ok(());
    };
    let current = scope_tag(
        collection,
        tenant,
        realm
            .revision(tenant, collection)
            .map_err(ApiError::from_coded)?,
    );
    let matches = raw.to_str().is_ok_and(|tags| {
        tags.split(',')
            .map(str::trim)
            .any(|tag| tag == "*" || tag_scope(tag) == Some(current.as_str()))
    });
    if matches {
        Ok(())
    } else {
        Err(etag_mismatch(
            "If-Match names an older revision; the resource changed since it was read.",
        ))
    }
}

/// AIP-163 dry runs need each method to validate without writing; no method does yet, so a
/// dry run is refused rather than reported as a success it was not.
pub(crate) fn refuse_validate_only(
    desc: &MethodDescriptor,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let asked = headers
        .get(VALIDATE_ONLY_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "" | "false" | "0"));
    if !asked {
        return Ok(());
    }
    Err(ApiError::new(ApiErrorInner {
        code: ConnectCode::Unimplemented,
        grdr_code: CODE_API_BAD_REQUEST.into(),
        reason: "VALIDATE_ONLY_UNSUPPORTED".into(),
        class: ErrorClass::Validation,
        message: format!(
            "{} has no dry run; nothing was checked or written.",
            desc.method
        ),
        fix: "Send the request without Grdr-Validate-Only.".into(),
        metadata: BTreeMap::new(),
    }))
}

pub(crate) fn contract_missing() -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::Internal,
        grdr_code: crate::connect_error::CODE_API_INTERNAL.into(),
        reason: "RPC_CONTRACT_UNAVAILABLE".into(),
        class: ErrorClass::Internal,
        message: "The RPC contract layer is not installed on this listener.".into(),
        fix: "Report this server build; the request was not processed.".into(),
        metadata: BTreeMap::new(),
    })
}

fn precondition_unsupported(desc: &MethodDescriptor) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_API_PRECONDITION_UNSUPPORTED.into(),
        reason: "PRECONDITION_UNSUPPORTED".into(),
        class: ErrorClass::Validation,
        message: format!(
            "{} has no etag, so If-Match cannot be checked.",
            desc.method
        ),
        fix: "Send the request without If-Match.".into(),
        metadata: BTreeMap::new(),
    })
}

fn idempotency_error(code: ConnectCode, reason: &str, message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code,
        grdr_code: CODE_API_IDEMPOTENCY.into(),
        reason: reason.into(),
        class: if code == ConnectCode::InvalidArgument {
            ErrorClass::Validation
        } else {
            ErrorClass::Conflict
        },
        message: message.into(),
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

fn no_store_replay_error(status: u16) -> ApiError {
    let mut metadata = BTreeMap::new();
    metadata.insert("original_status".to_owned(), status.to_string());
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_API_IDEMPOTENCY.into(),
        reason: "IDEMPOTENCY_REPLAY_REDACTED".into(),
        class: ErrorClass::Conflict,
        message: "This request already succeeded with this Idempotency-Key, and its one-time secret response cannot be shown again.".into(),
        fix: "List the resource to confirm it exists, or send a new Idempotency-Key to issue a new secret.".into(),
        metadata,
    })
}

fn flag_unrecorded(mut response: Response, unrecorded: bool) -> Response {
    if unrecorded {
        response
            .headers_mut()
            .insert(UNRECORDED_HEADER, HeaderValue::from_static("true"));
    }
    response
}
