// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::sha256_hex;
use grdr_schema::limits::LimitsConfig;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::store::kv::{DurableKv, Expect, KvError, Versioned};

pub(crate) const NAMESPACE: &str = "rest.idempotency";
const COUNT_NAMESPACE: &str = "rest.idempotency_count";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum IdempotencyRecord {
    InFlight {
        request_hash: String,
        started_unix: i64,
    },
    Completed {
        request_hash: String,
        status: u16,
        content_type: Option<String>,
        body_b64: String,
        completed_unix: i64,
    },
    CompletedRedacted {
        request_hash: String,
        completed_unix: i64,
    },
}

#[derive(Debug, Clone)]
pub enum IdempotencyLookup {
    Miss,
    Replay {
        status: u16,
        content_type: Option<String>,
        body: Vec<u8>,
    },
    CompletedNoReplay,
    InFlight,
    PayloadConflict,
    QuotaExceeded,
    Unavailable,
}

#[derive(Clone)]
pub struct IdempotencyCache {
    kv: DurableKv,
    limits: Arc<LimitsConfig>,
}

impl IdempotencyRecord {
    fn request_hash(&self) -> &str {
        match self {
            Self::InFlight { request_hash, .. }
            | Self::Completed { request_hash, .. }
            | Self::CompletedRedacted { request_hash, .. } => request_hash,
        }
    }

    fn started_unix(&self) -> i64 {
        match self {
            Self::InFlight { started_unix, .. } => *started_unix,
            Self::Completed { completed_unix, .. }
            | Self::CompletedRedacted { completed_unix, .. } => *completed_unix,
        }
    }

    fn is_expired(&self, now: i64, limits: &LimitsConfig) -> bool {
        let rest = &limits.server.rest;
        let ttl = match self {
            Self::InFlight { .. } => rest.idempotency_in_flight_secs,
            Self::Completed { .. } | Self::CompletedRedacted { .. } => rest.idempotency_ttl_secs,
        };
        let age = now.saturating_sub(self.started_unix());
        u64::try_from(age).is_ok_and(|age| age >= ttl)
    }
}

impl IdempotencyCache {
    pub fn new(kv: DurableKv, limits: Arc<LimitsConfig>) -> Self {
        Self { kv, limits }
    }

    pub fn composite_key(
        tenant_id: &str,
        principal_id: &str,
        method: &str,
        path: &str,
        key: &str,
    ) -> String {
        format!("{tenant_id}|{principal_id}|{method}|{path}|{}", key.trim())
    }

    pub async fn begin(
        &self,
        tenant_id: &str,
        composite_key: &str,
        request_bytes: &[u8],
    ) -> IdempotencyLookup {
        let _gate = self.kv.lock().await;
        self.begin_locked(tenant_id, composite_key, request_bytes)
            .unwrap_or(IdempotencyLookup::Unavailable)
    }

    fn begin_locked(
        &self,
        tenant_id: &str,
        composite_key: &str,
        request_bytes: &[u8],
    ) -> Result<IdempotencyLookup, KvError> {
        let now = Timestamp::now().as_second();
        let request_hash = sha256_hex(request_bytes);
        let key = record_key(tenant_id, composite_key);
        let mut replacing_expired = false;
        if let Some(existing) = self.kv.get::<IdempotencyRecord>(NAMESPACE, &key)? {
            let record = existing.value;
            if !record.is_expired(now, &self.limits) {
                return Ok(classify(&record, &request_hash));
            }
            replacing_expired = true;
        }
        if !replacing_expired && !self.reserve_slot(tenant_id, now)? {
            return Ok(IdempotencyLookup::QuotaExceeded);
        }
        self.kv.put(
            NAMESPACE,
            &key,
            Expect::Any,
            &IdempotencyRecord::InFlight {
                request_hash,
                started_unix: now,
            },
        )?;
        Ok(IdempotencyLookup::Miss)
    }

    pub async fn finish(
        &self,
        tenant_id: &str,
        composite_key: &str,
        request_bytes: &[u8],
        status: u16,
        content_type: Option<String>,
        body: &[u8],
    ) -> Result<(), KvError> {
        let _gate = self.kv.lock().await;
        self.kv.put(
            NAMESPACE,
            &record_key(tenant_id, composite_key),
            Expect::Any,
            &IdempotencyRecord::Completed {
                request_hash: sha256_hex(request_bytes),
                status,
                content_type,
                body_b64: B64.encode(body),
                completed_unix: Timestamp::now().as_second(),
            },
        )?;
        Ok(())
    }

    /// Records completion without caching the response body, for endpoints carrying one-time secrets.
    pub async fn finish_redacted(
        &self,
        tenant_id: &str,
        composite_key: &str,
        request_bytes: &[u8],
    ) -> Result<(), KvError> {
        let _gate = self.kv.lock().await;
        self.kv.put(
            NAMESPACE,
            &record_key(tenant_id, composite_key),
            Expect::Any,
            &IdempotencyRecord::CompletedRedacted {
                request_hash: sha256_hex(request_bytes),
                completed_unix: Timestamp::now().as_second(),
            },
        )?;
        Ok(())
    }

    pub async fn abort(&self, tenant_id: &str, composite_key: &str) -> Result<(), KvError> {
        let _gate = self.kv.lock().await;
        let key = record_key(tenant_id, composite_key);
        let in_flight = matches!(
            self.kv.get::<IdempotencyRecord>(NAMESPACE, &key)?,
            Some(Versioned {
                value: IdempotencyRecord::InFlight { .. },
                ..
            })
        );
        if in_flight {
            self.kv.delete(NAMESPACE, &key)?;
            self.adjust_count(tenant_id, -1)?;
        }
        Ok(())
    }

    /// Takes one entry of the tenant's quota. At the cap it drops expired records, then the
    /// oldest completed one. A record still in flight is never evicted.
    fn reserve_slot(&self, tenant_id: &str, now: i64) -> Result<bool, KvError> {
        let cap = self.limits.server.rest.idempotency_entries_per_tenant;
        let count = self.read_count(tenant_id)?;
        if usize::try_from(count).is_ok_and(|c| c < cap) {
            self.adjust_count(tenant_id, 1)?;
            return Ok(true);
        }
        let prefix = format!("{tenant_id}/");
        let mut live: Vec<(String, IdempotencyRecord)> = Vec::new();
        for (key, versioned) in self.kv.list::<IdempotencyRecord>(NAMESPACE, &prefix)? {
            if versioned.value.is_expired(now, &self.limits) {
                self.kv.delete(NAMESPACE, &key)?;
            } else {
                live.push((key, versioned.value));
            }
        }
        if live.len() >= cap {
            let oldest_completed = live
                .iter()
                .filter(|(_, r)| {
                    matches!(
                        r,
                        IdempotencyRecord::Completed { .. }
                            | IdempotencyRecord::CompletedRedacted { .. }
                    )
                })
                .min_by_key(|(_, r)| r.started_unix())
                .map(|(k, _)| k.clone());
            let Some(victim) = oldest_completed else {
                self.write_count(tenant_id, live.len())?;
                return Ok(false);
            };
            self.kv.delete(NAMESPACE, &victim)?;
            live.retain(|(k, _)| *k != victim);
        }
        self.write_count(tenant_id, live.len().saturating_add(1))?;
        Ok(true)
    }

    fn read_count(&self, tenant_id: &str) -> Result<u64, KvError> {
        Ok(self
            .kv
            .get::<u64>(COUNT_NAMESPACE, tenant_id)?
            .map_or(0, |v| v.value))
    }

    fn write_count(&self, tenant_id: &str, count: usize) -> Result<(), KvError> {
        let value = u64::try_from(count).unwrap_or(u64::MAX);
        self.kv
            .put(COUNT_NAMESPACE, tenant_id, Expect::Any, &value)?;
        Ok(())
    }

    fn adjust_count(&self, tenant_id: &str, delta: i8) -> Result<(), KvError> {
        let step = u64::from(delta.unsigned_abs());
        self.kv
            .update::<u64, _>(COUNT_NAMESPACE, tenant_id, |current| {
                if delta >= 0 {
                    current.saturating_add(step)
                } else {
                    current.saturating_sub(step)
                }
            })?;
        Ok(())
    }
}

fn record_key(tenant_id: &str, composite_key: &str) -> String {
    format!("{tenant_id}/{}", sha256_hex(composite_key.as_bytes()))
}

fn classify(record: &IdempotencyRecord, request_hash: &str) -> IdempotencyLookup {
    if record.request_hash() != request_hash {
        return IdempotencyLookup::PayloadConflict;
    }
    match record {
        IdempotencyRecord::InFlight { .. } => IdempotencyLookup::InFlight,
        IdempotencyRecord::Completed {
            status,
            content_type,
            body_b64,
            ..
        } => match B64.decode(body_b64) {
            Ok(body) => IdempotencyLookup::Replay {
                status: *status,
                content_type: content_type.clone(),
                body,
            },
            Err(_) => IdempotencyLookup::Unavailable,
        },
        IdempotencyRecord::CompletedRedacted { .. } => IdempotencyLookup::CompletedNoReplay,
    }
}

pub(crate) const NON_REPLAYABLE_SECRET_REASON: &str = "IDEMPOTENCY_RESPONSE_NOT_REPLAYABLE";
pub(crate) const NON_REPLAYABLE_SECRET_MESSAGE: &str = "This operation already completed with this Idempotency-Key; its one-time secret cannot be shown again.";

pub(crate) fn set_no_store(headers: &mut axum::http::HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

pub fn non_replayable_secret_response() -> Response {
    let body = json!({
        "code": "failed_precondition",
        "reason": NON_REPLAYABLE_SECRET_REASON,
        "message": NON_REPLAYABLE_SECRET_MESSAGE,
    });
    let mut resp = (StatusCode::PRECONDITION_FAILED, axum::Json(body)).into_response();
    set_no_store(resp.headers_mut());
    resp
}

/// Doc 23 section 3: a missing key or a reused key is `INVALID_ARGUMENT` (HTTP 400 and 422),
/// a request still running is `ABORTED` (HTTP 409).
pub fn idempotency_error_response(reason: &str, status: StatusCode, message: &str) -> Response {
    let code = match status {
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => "invalid_argument",
        StatusCode::UNAUTHORIZED => "unauthenticated",
        StatusCode::TOO_MANY_REQUESTS => "resource_exhausted",
        StatusCode::CONFLICT => "aborted",
        _ => "failed_precondition",
    };
    let body = json!({ "code": code, "reason": reason, "message": message });
    (status, axum::Json(body)).into_response()
}

pub fn replay_response(status: u16, content_type: Option<String>, body: Vec<u8>) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut resp = (code, body).into_response();
    if let Some(ct) = content_type
        && let Ok(hv) = HeaderValue::from_str(&ct)
    {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    resp.headers_mut()
        .insert("idempotent-replay", HeaderValue::from_static("true"));
    resp
}
