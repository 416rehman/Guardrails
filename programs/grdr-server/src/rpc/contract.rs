// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The method-descriptor contract every Connect RPC passes (design/23 sections 3, 12 and 13):
//! the caller's quota for the method's rate class, `If-Match` and dry runs on mutations,
//! `Idempotency-Key` replay, and the `audit.access` record of a sensitive read. Each stage reads
//! only the method's descriptor and `contracts/limits.toml`, so a new method inherits all of them.

use std::collections::BTreeMap;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::AuditEntry;
use grdr_proto::common::{CollectionKind, ErrorClass, MethodDescriptor, RateClass};
use grdr_schema::limits::{LimitsConfig, ServerRpcLimits};
use grdr_strings::sanitize_untrusted_text;

use crate::auth::AuthContext;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_IDEMPOTENCY, CODE_API_PRECONDITION_UNSUPPORTED,
    CODE_API_RATE_LIMITED, ConnectCode, WireEncoding,
};
use crate::routes::rest::idempotency::{IdempotencyCache, IdempotencyLookup, replay_response};
use crate::routes::rest::rate_limit::{
    RateDecision, RateLimitConfig, TenantRateLimiter, TrafficClass, attach_rate_limit_headers,
};
use crate::store::AppState;
use crate::store::kv::etag_mismatch;

pub(crate) const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
pub(crate) const VALIDATE_ONLY_HEADER: &str = "grdr-validate-only";
const IDEMPOTENT_METHOD: &str = "POST";
const ACCESS_AUDIT_KIND: &str = "audit.access";
const AUDIT_TARGET_MAX_CHARS: usize = 160;
const TARGET_FIELDS: &[&str] = &["name", "id"];

/// The Connect contract's state for one listener: its quota table and the durable replay store.
#[derive(Clone)]
pub struct RpcContract {
    limiter: TenantRateLimiter,
    idempotency: IdempotencyCache,
}

/// Where a mutating call stands with its `Idempotency-Key`.
pub(crate) enum Replay {
    /// No key: the call runs and nothing is kept.
    Untracked,
    /// A new key: the call runs and its response is kept under the key for 24 hours.
    Record { composite: String, request: Vec<u8> },
    /// The key answered before with the same request: this is that answer.
    Stored(Response),
}

impl RpcContract {
    pub fn new(state: &AppState) -> Self {
        Self {
            limiter: TenantRateLimiter::new(RateLimitConfig::from_limits(&state.limits)),
            idempotency: IdempotencyCache::new(state.kv.clone(), state.limits.clone()),
        }
    }

    /// Takes one call from the principal's quota for the method's rate class in its
    /// organisation. `Ok(None)` is a class that is never throttled; `Err` is a refusal.
    pub(crate) async fn admit(
        &self,
        limits: &LimitsConfig,
        desc: &MethodDescriptor,
        auth: &AuthContext,
    ) -> Result<Option<RateDecision>, RateDecision> {
        let Some((class, limit)) = class_budget(&limits.server.rpc, desc.rate_class) else {
            return Ok(None);
        };
        let decision = self
            .limiter
            .check_with_limit(&auth.tenant_id, &auth.principal_id, class, limit)
            .await;
        if decision.allowed {
            Ok(Some(decision))
        } else {
            Err(decision)
        }
    }

    /// Looks the call's `Idempotency-Key` up. The request digest covers the wire encoding and
    /// the Protobuf encoding of the request, so JSON whitespace or field order never makes a retry differ.
    pub(crate) async fn begin_replay(
        &self,
        auth: &AuthContext,
        desc: &MethodDescriptor,
        headers: &HeaderMap,
        encoding: WireEncoding,
        proto_request: &[u8],
    ) -> Result<Replay, ApiError> {
        let Some(key) = headers
            .get(IDEMPOTENCY_KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|k| !k.is_empty())
        else {
            return Ok(Replay::Untracked);
        };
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

    /// Keeps the response under the key, or frees the key when the call failed on the server's
    /// side so a retry runs it again.
    pub(crate) async fn finish_replay(
        &self,
        auth: &AuthContext,
        composite: &str,
        request: &[u8],
        server_failed: bool,
        response: Response,
    ) -> Response {
        if server_failed {
            let freed = self.idempotency.abort(&auth.tenant_id, composite).await;
            return flag_unrecorded(response, freed.is_err());
        }
        let (parts, body) = response.into_parts();
        let Ok(bytes) = to_bytes(body, usize::MAX).await else {
            let _ = self.idempotency.abort(&auth.tenant_id, composite).await;
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let content_type = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let recorded = self
            .idempotency
            .finish(
                &auth.tenant_id,
                composite,
                request,
                parts.status.as_u16(),
                content_type,
                &bytes,
            )
            .await;
        flag_unrecorded(
            Response::from_parts(parts, Body::from(bytes)),
            recorded.is_err(),
        )
    }
}

/// The quota class and its budget per window. Health checks and ingest have none: a liveness
/// probe is never refused, and ingest of verdicts, findings and audit is never throttled (D-68).
fn class_budget(rpc: &ServerRpcLimits, class: RateClass) -> Option<(TrafficClass, u32)> {
    match class {
        RateClass::Health | RateClass::Ingest => None,
        RateClass::Interactive => Some((TrafficClass::Interactive, rpc.interactive_per_window)),
        RateClass::Critical => Some((TrafficClass::Critical, rpc.critical_per_window)),
        RateClass::Bulk => Some((TrafficClass::Bulk, rpc.bulk_per_window)),
        RateClass::Standard | RateClass::Unspecified => {
            Some((TrafficClass::Standard, rpc.standard_per_window))
        }
    }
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

/// AIP-154: a mutation naming `If-Match` runs only while the collection it writes is still at
/// the revision the tag names. `*` matches any revision.
pub(crate) fn check_if_match(
    state: &AppState,
    desc: &MethodDescriptor,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let Some(raw) = headers.get(header::IF_MATCH) else {
        return Ok(());
    };
    let Some(collection) = desc.collection else {
        return Err(precondition_unsupported(desc));
    };
    let current = state.revisions.current(collection);
    let matches = raw.to_str().is_ok_and(|tags| {
        tags.split(',')
            .map(str::trim)
            .any(|tag| tag == "*" || tag_revision(tag) == Some(current))
    });
    if matches {
        Ok(())
    } else {
        Err(etag_mismatch(
            "If-Match names an older revision; the resource changed since it was read.",
        ))
    }
}

/// The revision an etag of the form `"<digest>-v<revision>"` names.
fn tag_revision(tag: &str) -> Option<u64> {
    tag.trim_start_matches("W/")
        .trim_matches('"')
        .rsplit_once("-v")
        .and_then(|(_, revision)| revision.parse().ok())
}

/// AIP-163 dry run: the call passes every check of the contract and decodes, then stops before
/// the method runs, so nothing is written.
pub(crate) fn is_validate_only(headers: &HeaderMap) -> bool {
    headers
        .get(VALIDATE_ONLY_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
}

pub(crate) fn mark_validate_only(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(VALIDATE_ONLY_HEADER, HeaderValue::from_static("true"));
    response
}

/// Appends the `audit.access` record of a sensitive read before its data leaves the server: a
/// read whose record cannot be written is refused (design/23 section 13).
pub(crate) async fn record_sensitive_read(
    state: &AppState,
    desc: &MethodDescriptor,
    auth: &AuthContext,
    request: &serde_json::Value,
) -> Result<(), ApiError> {
    let target = TARGET_FIELDS
        .iter()
        .filter_map(|field| request.get(field).and_then(serde_json::Value::as_str))
        .map(|value| sanitize_untrusted_text(value.trim()))
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| desc.path.to_owned());
    let target: String = target.chars().take(AUDIT_TARGET_MAX_CHARS).collect();
    let mut store = state.inner.write().await;
    let previous = store.audit.clone();
    store.audit.insert(
        0,
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: Timestamp::now(),
            kind: ACCESS_AUDIT_KIND.to_owned(),
            actor: auth.principal_id.clone(),
            summary: format!(
                "{}/{} read in organisation {}",
                desc.service, desc.method, auth.tenant_id
            ),
            target,
        },
    );
    if let Err(err) = state.persist_store(&store) {
        store.audit = previous;
        return Err(ApiError::from_coded(err));
    }
    drop(store);
    state.bump_revision(CollectionKind::AuditEvents);
    Ok(())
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

fn flag_unrecorded(mut response: Response, failed: bool) -> Response {
    if failed {
        response.headers_mut().insert(
            "idempotency-record-failed",
            HeaderValue::from_static("true"),
        );
    }
    response
}
