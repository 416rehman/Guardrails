// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Singleflight coalescing verdict cache service with token budget enforcement and P8 metadata
//! receipts (`docs/design/19-ai-and-ml.md`, `D-68`, `P8`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use grdr_ports::{
    CouldNotLookCause, JudgeBackend, JudgeCacheClaim, JudgeCacheKey, JudgeCacheLookup,
    JudgeCacheStatus, JudgeError, JudgePurpose, JudgeReceiptRecord, JudgeRequest, JudgeResponse,
    JudgeVerdict, JudgeVerdictCacheRepo, OrgId, SingleCtx, UsageLedgerRecord,
    validate_judge_cache_key, validate_judge_reason_code,
};
use grdr_schema::limits::embedded_limits;
use tokio::sync::Notify;

use super::budget::{BudgetTracker, PendingClaimHandle, utc_month_bucket};

/// Outcome of a cached judge evaluation carrying metadata-only receipt and optional usage record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedJudgeOutcome {
    pub verdict: JudgeVerdict,
    pub reason_code: String,
    pub cache_hit: bool,
    pub receipt: JudgeReceiptRecord,
    pub usage_ledger: Option<UsageLedgerRecord>,
}

/// Coordinates cache lookups, in-flight request coalescing (10 concurrent callers -> 1 backend
/// call), token budgets, and metadata-only P8 receipts for one bound organisation.
pub struct CachedJudgeService {
    org_id: OrgId,
    backend: Arc<dyn JudgeBackend>,
    cache: Arc<dyn JudgeVerdictCacheRepo>,
    prompt_pack_version: String,
    key_owner: String,
    ancestor_ids: Vec<String>,
    cache_max_entries: usize,
    pending_lease_ms: i64,
    max_wait_timeout_ms: u32,
    budget: Arc<BudgetTracker>,
    in_flight: Arc<Mutex<HashMap<JudgeCacheKey, Arc<Notify>>>>,
}

struct InFlightHandle {
    map: Arc<Mutex<HashMap<JudgeCacheKey, Arc<Notify>>>>,
    key: JudgeCacheKey,
    notify: Arc<Notify>,
}

impl Drop for InFlightHandle {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

impl CachedJudgeService {
    /// Builds a service bound to `org_id` using bounds from `contracts/limits.toml`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        org_id: OrgId,
        backend: Arc<dyn JudgeBackend>,
        cache: Arc<dyn JudgeVerdictCacheRepo>,
        prompt_pack_version: String,
        key_owner: String,
        ancestor_ids: Vec<String>,
        monthly_token_budget: Option<u64>,
        cache_max_entries: Option<usize>,
    ) -> Result<Self, JudgeError> {
        let info = backend.describe();
        if let Some(bound_org) = &info.org_id
            && bound_org != &org_id
        {
            return Err(JudgeError::policy_denied(
                "judge backend is bound to a different organisation",
            ));
        }
        let limits = embedded_limits().map_err(|e| {
            JudgeError::invalid_request(format!("embedded limits unavailable: {e}"))
        })?;
        let j = &limits.server.judge;
        let monthly_limit = monthly_token_budget.unwrap_or(j.monthly_token_budget);
        if monthly_limit == 0 || monthly_limit > j.monthly_token_budget {
            return Err(JudgeError::invalid_request(format!(
                "monthly_token_budget must lie in 1..={}",
                j.monthly_token_budget
            )));
        }
        let max_entries = cache_max_entries.unwrap_or(j.cache_max_entries_per_org);
        if max_entries == 0 || max_entries > j.cache_max_entries_per_org {
            return Err(JudgeError::invalid_request(format!(
                "cache_max_entries must lie in 1..={}",
                j.cache_max_entries_per_org
            )));
        }
        Ok(Self {
            org_id,
            backend,
            cache,
            prompt_pack_version,
            key_owner,
            ancestor_ids,
            cache_max_entries: max_entries,
            pending_lease_ms: i64::from(j.pending_lease_ms),
            max_wait_timeout_ms: j.max_timeout_ms,
            budget: Arc::new(BudgetTracker::new(monthly_limit, j.max_tracked_budget_orgs)),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Non-blocking cache lookup returning `Pending` mapped to `CouldNotLook { cause: Pending }`.
    pub fn lookup_cached_only(
        &self,
        ctx: &SingleCtx,
        purpose: JudgePurpose,
        content_digest: &str,
        now_ms: i64,
    ) -> Result<Option<CachedJudgeOutcome>, JudgeError> {
        self.check_org(ctx)?;
        let key = self.cache_key(purpose, content_digest);
        validate_judge_cache_key(ctx, &key).map_err(|e| JudgeError::invalid_request(e.message))?;
        match self
            .cache
            .get_verdict(ctx, &key, now_ms)
            .map_err(cache_err)?
        {
            JudgeCacheLookup::Hit(entry) => Ok(resolved_outcome(entry.status, &key, now_ms)),
            JudgeCacheLookup::Pending => Ok(Some(self.could_not_look_outcome(
                &key,
                CouldNotLookCause::Pending,
                now_ms,
            ))),
            JudgeCacheLookup::Miss => Ok(None),
        }
    }

    /// Evaluates `(ctx, purpose, content_digest)` with cache reuse, in-flight coalescing across
    /// concurrent callers, token budget checks, and P8 metadata-only receipt output.
    pub async fn evaluate<F>(
        &self,
        ctx: &SingleCtx,
        purpose: JudgePurpose,
        content_digest: &str,
        req: JudgeRequest,
        now_ms: i64,
        parse_verdict: F,
    ) -> Result<CachedJudgeOutcome, JudgeError>
    where
        F: Fn(&JudgeResponse) -> Result<(JudgeVerdict, String), JudgeError>,
    {
        self.check_org(ctx)?;
        let key = self.cache_key(purpose, content_digest);
        validate_judge_cache_key(ctx, &key).map_err(|e| JudgeError::invalid_request(e.message))?;
        if req.purpose != purpose || req.model_id != key.model_id {
            return Err(JudgeError::invalid_request(
                "judge request purpose or model_id does not match cache key",
            ));
        }

        if let JudgeCacheLookup::Hit(entry) = self
            .cache
            .get_verdict(ctx, &key, now_ms)
            .map_err(cache_err)?
            && let Some(outcome) = resolved_outcome(entry.status, &key, now_ms)
        {
            return Ok(outcome);
        }

        let wait_timeout =
            Duration::from_millis(u64::from(req.timeout_ms.min(self.max_wait_timeout_ms)));
        let (notify, is_leader) = self.acquire_singleflight(&key)?;
        if !is_leader {
            return self
                .await_coalesced(ctx, &key, notify, wait_timeout, now_ms)
                .await;
        }
        let _in_flight = InFlightHandle {
            map: Arc::clone(&self.in_flight),
            key: key.clone(),
            notify,
        };

        match self
            .cache
            .claim_pending(
                ctx,
                &key,
                now_ms,
                self.pending_lease_ms,
                self.cache_max_entries,
            )
            .map_err(cache_err)?
        {
            JudgeCacheClaim::Hit(entry) => {
                if let Some(outcome) = resolved_outcome(entry.status, &key, now_ms) {
                    return Ok(outcome);
                }
                return Ok(self.could_not_look_outcome(&key, CouldNotLookCause::Pending, now_ms));
            }
            JudgeCacheClaim::AlreadyPending => {
                return Ok(self.could_not_look_outcome(&key, CouldNotLookCause::Pending, now_ms));
            }
            JudgeCacheClaim::Acquired => {}
        }

        let mut pending =
            PendingClaimHandle::new(Arc::clone(&self.cache), ctx.clone(), key.clone(), now_ms);
        let req_max_output_tokens = u64::from(req.max_output_tokens);
        let estimated_input = u64::try_from(
            req.policy_prefix
                .len()
                .saturating_add(req.framed_records.len())
                .div_ceil(4),
        )
        .unwrap_or(u64::MAX);
        let reservation_amount = estimated_input.saturating_add(req_max_output_tokens);
        let bucket = utc_month_bucket(now_ms);
        let Some(reservation) = self
            .budget
            .reserve(&self.org_id, bucket, reservation_amount)
        else {
            pending.release().map_err(cache_err)?;
            return Ok(self.could_not_look_outcome(&key, CouldNotLookCause::Budget, now_ms));
        };

        let resp = match self.backend.complete(req).await {
            Ok(resp) => resp,
            Err(err) => {
                reservation.settle(0);
                pending.release().map_err(cache_err)?;
                return Ok(self.could_not_look_outcome(&key, err.could_not_look_cause(), now_ms));
            }
        };
        if let Some(resp_org) = &resp.usage.org_id
            && resp_org != self.org_id.as_str()
        {
            reservation.settle(0);
            pending.release().map_err(cache_err)?;
            return Err(JudgeError::policy_denied(
                "judge backend returned usage attributed to a different organisation",
            ));
        }

        let actual_tokens = resp.usage.total_tokens();
        let completion_ceiling = req_max_output_tokens.saturating_mul(2);
        let settle_ceiling = reservation_amount.saturating_mul(4);
        let usage_over_envelope =
            resp.usage.completion_tokens > completion_ceiling || actual_tokens > settle_ceiling;
        reservation.settle(actual_tokens.min(settle_ceiling));
        let usage_ledger = UsageLedgerRecord::from_usage(
            self.org_id.as_str(),
            self.ancestor_ids.clone(),
            &self.key_owner,
            &resp.usage,
        );
        if usage_over_envelope {
            pending.release().map_err(cache_err)?;
            return Ok(self.could_not_look_outcome_with_usage(
                &key,
                CouldNotLookCause::Malformed,
                now_ms,
                Some(usage_ledger),
            ));
        }

        if resp.reported_model != key.model_id || resp.usage.model_id != key.model_id {
            pending.release().map_err(cache_err)?;
            return Ok(self.could_not_look_outcome_with_usage(
                &key,
                CouldNotLookCause::Malformed,
                now_ms,
                Some(usage_ledger),
            ));
        }

        let (verdict, reason_code) = match parse_verdict(&resp) {
            Ok((JudgeVerdict::CouldNotLook { cause }, _)) => {
                pending.release().map_err(cache_err)?;
                return Ok(self.could_not_look_outcome_with_usage(
                    &key,
                    cause,
                    now_ms,
                    Some(usage_ledger),
                ));
            }
            Ok(pair) if validate_judge_reason_code(&pair.1).is_ok() => pair,
            _ => {
                pending.release().map_err(cache_err)?;
                return Ok(self.could_not_look_outcome_with_usage(
                    &key,
                    CouldNotLookCause::Malformed,
                    now_ms,
                    Some(usage_ledger),
                ));
            }
        };

        if let Err(err) = self.cache.store_verdict(
            ctx,
            &key,
            &verdict,
            &reason_code,
            now_ms,
            self.cache_max_entries,
        ) {
            let _ = pending.release();
            return Err(cache_err(err));
        }
        pending.disarm();

        Ok(CachedJudgeOutcome {
            verdict,
            reason_code: reason_code.clone(),
            cache_hit: false,
            receipt: JudgeReceiptRecord {
                org_id: key.org_id.as_str().to_owned(),
                purpose: key.purpose,
                content_digest: key.content_digest.clone(),
                model_id: key.model_id.clone(),
                prompt_pack_version: key.prompt_pack_version.clone(),
                verdict,
                corroborated: false,
                reason_code,
                recorded_at_ms: now_ms,
            },
            usage_ledger: Some(usage_ledger),
        })
    }

    fn check_org(&self, ctx: &SingleCtx) -> Result<(), JudgeError> {
        if ctx.organisation_id() != &self.org_id {
            return Err(JudgeError::policy_denied(
                "request tenant context does not match bound judge organisation",
            ));
        }
        Ok(())
    }

    fn cache_key(&self, purpose: JudgePurpose, digest: &str) -> JudgeCacheKey {
        JudgeCacheKey {
            org_id: self.org_id.clone(),
            purpose,
            content_digest: digest.to_owned(),
            prompt_pack_version: self.prompt_pack_version.clone(),
            model_id: self.backend.describe().pinned_model_revision,
        }
    }

    fn acquire_singleflight(&self, key: &JudgeCacheKey) -> Result<(Arc<Notify>, bool), JudgeError> {
        let mut map = self
            .in_flight
            .lock()
            .map_err(|_| JudgeError::unavailable("judge singleflight lock poisoned"))?;
        if let Some(existing) = map.get(key) {
            return Ok((Arc::clone(existing), false));
        }
        let notify = Arc::new(Notify::new());
        map.insert(key.clone(), Arc::clone(&notify));
        Ok((notify, true))
    }

    pub(super) async fn await_coalesced(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        notify: Arc<Notify>,
        wait_timeout: Duration,
        now_ms: i64,
    ) -> Result<CachedJudgeOutcome, JudgeError> {
        // Enable waiter registration before locking so notify_waiters cannot fire in between.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let still_running = self
            .in_flight
            .lock()
            .map_err(|_| JudgeError::unavailable("judge singleflight lock poisoned"))?
            .contains_key(key);
        if still_running && tokio::time::timeout(wait_timeout, notified).await.is_err() {
            return Ok(self.could_not_look_outcome(key, CouldNotLookCause::Timeout, now_ms));
        }
        match self
            .cache
            .get_verdict(ctx, key, now_ms)
            .map_err(cache_err)?
        {
            JudgeCacheLookup::Hit(entry) => Ok(resolved_outcome(entry.status, key, now_ms)
                .unwrap_or_else(|| {
                    self.could_not_look_outcome(key, CouldNotLookCause::Pending, now_ms)
                })),
            JudgeCacheLookup::Pending | JudgeCacheLookup::Miss => {
                Ok(self.could_not_look_outcome(key, CouldNotLookCause::Pending, now_ms))
            }
        }
    }

    fn could_not_look_outcome(
        &self,
        key: &JudgeCacheKey,
        cause: CouldNotLookCause,
        now_ms: i64,
    ) -> CachedJudgeOutcome {
        self.could_not_look_outcome_with_usage(key, cause, now_ms, None)
    }

    fn could_not_look_outcome_with_usage(
        &self,
        key: &JudgeCacheKey,
        cause: CouldNotLookCause,
        now_ms: i64,
        usage_ledger: Option<UsageLedgerRecord>,
    ) -> CachedJudgeOutcome {
        let verdict = JudgeVerdict::CouldNotLook { cause };
        let reason_code = reason_code_for_cause(cause).to_owned();
        CachedJudgeOutcome {
            verdict,
            reason_code: reason_code.clone(),
            cache_hit: false,
            receipt: JudgeReceiptRecord {
                org_id: key.org_id.as_str().to_owned(),
                purpose: key.purpose,
                content_digest: key.content_digest.clone(),
                model_id: key.model_id.clone(),
                prompt_pack_version: key.prompt_pack_version.clone(),
                verdict,
                corroborated: false,
                reason_code,
                recorded_at_ms: now_ms,
            },
            usage_ledger,
        }
    }
}

fn resolved_outcome(
    status: JudgeCacheStatus,
    key: &JudgeCacheKey,
    now_ms: i64,
) -> Option<CachedJudgeOutcome> {
    let JudgeCacheStatus::Resolved {
        verdict,
        reason_code,
        ..
    } = status
    else {
        return None;
    };
    Some(CachedJudgeOutcome {
        verdict,
        reason_code: reason_code.clone(),
        cache_hit: true,
        receipt: JudgeReceiptRecord {
            org_id: key.org_id.as_str().to_owned(),
            purpose: key.purpose,
            content_digest: key.content_digest.clone(),
            model_id: key.model_id.clone(),
            prompt_pack_version: key.prompt_pack_version.clone(),
            verdict,
            corroborated: false,
            reason_code,
            recorded_at_ms: now_ms,
        },
        usage_ledger: None,
    })
}

pub(crate) fn reason_code_for_cause(cause: CouldNotLookCause) -> &'static str {
    match cause {
        CouldNotLookCause::Timeout => "judge.timeout",
        CouldNotLookCause::Budget => "judge.budget_exceeded",
        CouldNotLookCause::BackendDown => "judge.backend_down",
        CouldNotLookCause::Pending => "judge.pending",
        CouldNotLookCause::Malformed => "judge.malformed",
        CouldNotLookCause::PolicyDenied => "judge.policy_denied",
    }
}

fn cache_err(err: grdr_model::CodedError) -> JudgeError {
    JudgeError::unavailable(format!("judge verdict cache error: {}", err.code))
}
