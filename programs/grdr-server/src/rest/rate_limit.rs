// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde_json::json;
use tokio::sync::Mutex;

use grdr_schema::limits::LimitsConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficClass {
    Ingest,
    Critical,
    Interactive,
    Standard,
    Bulk,
}

#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    pub window_seconds: i64,
    pub default_limit: u32,
    pub max_buckets: usize,
    /// Share of the limit, in percent, at which bulk requests are shed.
    pub bulk_shed_percent: u32,
    /// Share of the limit, in percent, at which standard requests are shed.
    pub standard_shed_percent: u32,
}

#[derive(Debug, Clone)]
pub struct RateDecision {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_seconds: i64,
    pub reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BucketKey {
    tenant_id: String,
    principal_id: String,
    class: TrafficClass,
}

#[derive(Debug, Clone, Default)]
struct BucketWindow {
    timestamps: VecDeque<i64>,
    last_seen_sec: i64,
    blocked_until: i64,
}

#[derive(Debug, Clone)]
pub struct TenantRateLimiter {
    config: RateLimitConfig,
    buckets: Arc<Mutex<BTreeMap<BucketKey, BucketWindow>>>,
}

impl RateLimitConfig {
    /// The per-minute limit plus the configured burst allowance, over the configured window.
    pub fn from_limits(limits: &LimitsConfig) -> Self {
        let rest = &limits.server.rest;
        Self {
            window_seconds: i64::try_from(rest.rate_limit_window_secs).unwrap_or(i64::MAX),
            default_limit: rest
                .rate_limit_default_per_min
                .saturating_add(rest.rate_limit_burst),
            max_buckets: rest.rate_limit_buckets,
            bulk_shed_percent: rest.shed_bulk_percent,
            standard_shed_percent: rest.shed_standard_percent,
        }
    }
}

impl TenantRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub async fn peek(
        &self,
        tenant_id: &str,
        principal_id: &str,
        class: TrafficClass,
    ) -> Option<RateDecision> {
        if class == TrafficClass::Ingest {
            return None;
        }
        let now = Timestamp::now().as_second();
        let effective_limit = self.config.default_limit.max(1);
        let window_secs = self.config.window_seconds.max(1);
        let key = BucketKey {
            tenant_id: tenant_id.to_owned(),
            principal_id: principal_id.to_owned(),
            class,
        };
        let mut guard = self.buckets.lock().await;
        let entry = guard.get_mut(&key)?;
        prune_window(entry, now, window_secs);
        let count = u32::try_from(entry.timestamps.len()).unwrap_or(u32::MAX);
        let threshold = self.threshold_for(effective_limit, class);
        if count < threshold {
            if entry.blocked_until <= now {
                entry.blocked_until = 0;
            }
            return None;
        }
        let oldest_ts = entry.timestamps.front().copied().unwrap_or(now);
        let elapsed = now.saturating_sub(oldest_ts).max(0);
        let reset = window_secs.saturating_sub(elapsed).max(1);
        entry.last_seen_sec = now;
        entry.blocked_until = entry.blocked_until.max(now.saturating_add(reset));
        Some(RateDecision {
            allowed: false,
            limit: effective_limit,
            remaining: 0,
            reset_seconds: reset,
            reason: if count >= effective_limit {
                "RATE_LIMIT_EXCEEDED"
            } else {
                "PRIORITY_SHEDDING"
            },
        })
    }

    pub async fn check(
        &self,
        tenant_id: &str,
        principal_id: &str,
        class: TrafficClass,
    ) -> RateDecision {
        self.check_with_limit(tenant_id, principal_id, class, self.config.default_limit)
            .await
    }

    pub async fn check_with_limit(
        &self,
        tenant_id: &str,
        principal_id: &str,
        class: TrafficClass,
        limit: u32,
    ) -> RateDecision {
        self.check_inner(tenant_id, principal_id, class, limit, false)
            .await
    }

    /// Checks a rate bucket and evicts the soonest-expiring entry when full, avoiding global
    /// lockout behind a shared table cap. Callers should shard by peer network prefix.
    pub async fn check_with_limit_evicting(
        &self,
        tenant_id: &str,
        principal_id: &str,
        class: TrafficClass,
        limit: u32,
    ) -> RateDecision {
        self.check_inner(tenant_id, principal_id, class, limit, true)
            .await
    }

    async fn check_inner(
        &self,
        tenant_id: &str,
        principal_id: &str,
        class: TrafficClass,
        limit: u32,
        evict_blocked: bool,
    ) -> RateDecision {
        let now = Timestamp::now().as_second();
        if class == TrafficClass::Ingest {
            return RateDecision {
                allowed: true,
                limit,
                remaining: limit,
                reset_seconds: self.config.window_seconds,
                reason: "INGEST_EXEMPT",
            };
        }

        let effective_limit = limit.max(1);
        let window_secs = self.config.window_seconds.max(1);
        let max_buckets = self.config.max_buckets.max(1);
        let key = BucketKey {
            tenant_id: tenant_id.to_owned(),
            principal_id: principal_id.to_owned(),
            class,
        };

        let mut guard = self.buckets.lock().await;
        if !guard.contains_key(&key) && guard.len() >= max_buckets {
            guard.retain(|_, b| {
                now.saturating_sub(b.last_seen_sec) < window_secs || b.blocked_until > now
            });
            while guard.len() >= max_buckets {
                let oldest = guard
                    .iter()
                    .filter(|(_, b)| b.blocked_until <= now)
                    .min_by_key(|(_, b)| b.last_seen_sec)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    guard.remove(&k);
                    continue;
                }
                if evict_blocked
                    && let Some(k) = guard
                        .iter()
                        .min_by_key(|(_, b)| (b.blocked_until, b.last_seen_sec))
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&k);
                    continue;
                }
                let shortest = guard
                    .values()
                    .map(|b| b.blocked_until.saturating_sub(now).max(1))
                    .min()
                    .unwrap_or(window_secs)
                    .max(1);
                return RateDecision {
                    allowed: false,
                    limit: effective_limit,
                    remaining: 0,
                    reset_seconds: shortest,
                    reason: "RATE_LIMIT_EXCEEDED",
                };
            }
        }

        let entry = guard.entry(key).or_default();
        prune_window(entry, now, window_secs);
        entry.last_seen_sec = now;

        let count = u32::try_from(entry.timestamps.len()).unwrap_or(u32::MAX);
        let oldest_ts = entry.timestamps.front().copied().unwrap_or(now);
        let elapsed = now.saturating_sub(oldest_ts).max(0);
        let reset = window_secs.saturating_sub(elapsed).max(1);

        let threshold = self.threshold_for(effective_limit, class);
        if count >= threshold {
            entry.blocked_until = entry.blocked_until.max(now.saturating_add(reset));
            let reason = if count >= effective_limit {
                "RATE_LIMIT_EXCEEDED"
            } else {
                "PRIORITY_SHEDDING"
            };
            return RateDecision {
                allowed: false,
                limit: effective_limit,
                remaining: 0,
                reset_seconds: reset,
                reason,
            };
        }

        entry.blocked_until = 0;
        entry.timestamps.push_back(now);
        let next_count = u32::try_from(entry.timestamps.len()).unwrap_or(u32::MAX);
        RateDecision {
            allowed: true,
            limit: effective_limit,
            remaining: effective_limit.saturating_sub(next_count),
            reset_seconds: reset,
            reason: "OK",
        }
    }

    fn threshold_for(&self, effective_limit: u32, class: TrafficClass) -> u32 {
        match class {
            TrafficClass::Bulk => share_of(effective_limit, self.config.bulk_shed_percent),
            TrafficClass::Standard => share_of(effective_limit, self.config.standard_shed_percent),
            TrafficClass::Critical | TrafficClass::Interactive | TrafficClass::Ingest => {
                effective_limit
            }
        }
        .max(1)
    }
}

fn prune_window(entry: &mut BucketWindow, now: i64, window_secs: i64) {
    while let Some(&front) = entry.timestamps.front() {
        if now.saturating_sub(front) >= window_secs {
            entry.timestamps.pop_front();
        } else {
            break;
        }
    }
}

fn share_of(limit: u32, percent: u32) -> u32 {
    limit.saturating_mul(percent) / 100
}

pub(crate) async fn rate_limit_for_class(
    axum::extract::State((app, class)): axum::extract::State<(
        crate::store::AppState,
        TrafficClass,
    )>,
    axum::extract::Extension(limiter): axum::extract::Extension<TenantRateLimiter>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let Some(auth) = request
        .extensions()
        .get::<crate::auth::AuthContext>()
        .cloned()
    else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({
                "code": "unauthenticated",
                "message": "Authentication context required.",
            })),
        )
            .into_response();
    };
    let window_secs =
        i64::try_from(app.limits.server.rest.rate_limit_window_secs).unwrap_or(i64::MAX);
    let decision = limiter
        .check(&auth.tenant_id, &auth.principal_id, class)
        .await;
    if !decision.allowed {
        return rate_limited_response(&decision, window_secs);
    }
    let mut response = next.run(request).await;
    attach_rate_limit_headers(response.headers_mut(), &decision, window_secs);
    response
}

pub fn attach_rate_limit_headers(
    headers: &mut HeaderMap,
    decision: &RateDecision,
    window_secs: i64,
) {
    let policy_val = format!("default;q={};w={window_secs}", decision.limit);
    let state_val = format!(
        "default;r={};t={}",
        decision.remaining, decision.reset_seconds
    );
    if let Ok(v) = HeaderValue::from_str(&policy_val) {
        headers.insert("ratelimit-policy", v);
    }
    if let Ok(v) = HeaderValue::from_str(&state_val) {
        headers.insert("ratelimit", v);
    }
    if !decision.allowed
        && let Ok(v) = HeaderValue::from_str(&decision.reset_seconds.to_string())
    {
        headers.insert("retry-after", v);
    }
}

pub fn rate_limited_response(decision: &RateDecision, window_secs: i64) -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Json(json!({
            "code": "resource_exhausted",
            "reason": decision.reason,
            "message": "Tenant rate limit reached; retry after the reset window.",
            "retryAfterSeconds": decision.reset_seconds,
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    attach_rate_limit_headers(resp.headers_mut(), decision, window_secs);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn actively_blocked_bucket_is_not_evicted_by_new_principals() {
        let limiter = TenantRateLimiter::new(RateLimitConfig {
            window_seconds: 60,
            default_limit: 1,
            max_buckets: 2,
            bulk_shed_percent: 100,
            standard_shed_percent: 100,
        });
        assert!(
            limiter
                .check("device-unauth", "198.51.100.1", TrafficClass::Critical)
                .await
                .allowed
        );
        assert!(
            !limiter
                .check("device-unauth", "198.51.100.1", TrafficClass::Critical)
                .await
                .allowed
        );
        for octet in 2..=12 {
            let peer = format!("198.51.100.{octet}");
            let _ = limiter
                .check("device-unauth", &peer, TrafficClass::Critical)
                .await;
        }
        assert!(
            limiter
                .peek("device-unauth", "198.51.100.1", TrafficClass::Critical)
                .await
                .is_some()
        );

        assert!(
            limiter
                .check("device-unauth", "198.51.100.99", TrafficClass::Critical)
                .await
                .allowed
        );
        assert!(
            !limiter
                .check("device-unauth", "198.51.100.99", TrafficClass::Critical)
                .await
                .allowed
        );
        assert!(
            !limiter
                .check("device-unauth", "198.51.100.200", TrafficClass::Critical)
                .await
                .allowed
        );
        assert!(
            limiter
                .peek("device-unauth", "198.51.100.1", TrafficClass::Critical)
                .await
                .is_some()
        );
    }
}
