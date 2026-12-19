// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-replica one-time token ledger, jti deny list and expiry pruning (`#598`).
//!
//! Every replica reads and writes the shared relational store (`docs/design/20`), so a token is
//! accepted once and a revocation applies on every replica (`docs/design/15` §1 item 8).

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;

use grdr_identity::jwt_keys::MAX_FEDERATION_TOKEN_TTL_SECS;
use grdr_identity::token_exchange::VerifiedDpop;
use grdr_model::CodedError;
use grdr_ports::{
    JobPort, LeaseAcquireOutcome, LeaseState, OrgId, SingleCtx, TokenConsumeOutcome, TokenUseKind,
    TokenUseRepo,
};
use grdr_schema::limits::LimitsConfig;

use crate::routes::rest::rate_limit::{RateLimitConfig, TenantRateLimiter, TrafficClass};
use crate::store::AppState;

use super::runtime::{api_denied, api_internal, api_rate_limited, api_unauthorized};
use super::types::{FedError, FederationState};

pub(crate) const TOKEN_USE_PRUNE_LEASE: &str = "federation.token_use_prune";
const CONSUME_WINDOW_SECS: i64 = 60;
const CONSUME_BUCKET_ORG: &str = "token_use";
const LEDGER_UNAVAILABLE: &str = "The token use ledger is unavailable.";

#[derive(Clone)]
pub struct TokenUseLedger {
    pub(super) repo: Arc<dyn TokenUseRepo + Send + Sync>,
    jobs: Arc<dyn JobPort + Send + Sync>,
    consume_limiter: TenantRateLimiter,
    principal_consume_limit: u32,
    pub(super) max_skew_secs: i64,
    holder_id: String,
    lease_ttl_ms: i64,
    prune_interval_secs: u64,
    prune_jitter_secs: u64,
}

/// A record this request consumed, kept so the request can release it when it fails to apply
/// the message the record stands for.
pub(crate) struct ConsumedTokenUse {
    org_id: String,
    kind: TokenUseKind,
    key: String,
    expires_at_secs: i64,
}

/// One record to consume: `principal` is the verified subject the request acts for, and its
/// own rate bucket sits under the organisation's.
struct OneTimeUse<'a> {
    org_id: &'a str,
    principal: &'a str,
    kind: TokenUseKind,
    key: String,
    exp_secs: i64,
}

impl<'a> OneTimeUse<'a> {
    fn new(
        org_id: &'a str,
        principal: &'a str,
        kind: TokenUseKind,
        key: String,
        exp_secs: i64,
    ) -> Self {
        Self {
            org_id,
            principal,
            kind,
            key,
            exp_secs,
        }
    }
}

impl TokenUseLedger {
    pub(crate) fn from_app(app: &AppState) -> Self {
        Self::with_ports(app.kv.token_use_repo(), app.kv.jobs_port(), &app.limits)
    }

    pub(crate) fn with_ports(
        repo: Arc<dyn TokenUseRepo + Send + Sync>,
        jobs: Arc<dyn JobPort + Send + Sync>,
        limits: &LimitsConfig,
    ) -> Self {
        let holder_id = format!("fed-{}", uuid::Uuid::now_v7().simple());
        let lease_ttl_ms =
            i64::try_from(limits.server.outbox.claim_lease_ms.max(1_000)).unwrap_or(i64::MAX);
        let federation = &limits.server.federation;
        let prune_interval_secs = u64::from(federation.token_use_prune_secs.max(1));
        let prune_jitter_secs = (prune_interval_secs / 10).max(1);
        let max_skew_secs =
            i64::try_from(limits.server.preflight.clock_skew_http_fail_s).unwrap_or(i64::MAX);
        let consume_limiter = TenantRateLimiter::new(RateLimitConfig {
            window_seconds: CONSUME_WINDOW_SECS,
            default_limit: federation.token_uses_per_org_per_min.max(1),
            max_buckets: limits.server.rest.rate_limit_buckets.max(1),
            bulk_shed_percent: 100,
            standard_shed_percent: 100,
        });
        Self {
            repo,
            jobs,
            consume_limiter,
            principal_consume_limit: federation.token_uses_per_principal_per_min.max(1),
            max_skew_secs,
            holder_id,
            lease_ttl_ms,
            prune_interval_secs,
            prune_jitter_secs,
        }
    }

    #[cfg(test)]
    pub(crate) fn holder_id(&self) -> &str {
        &self.holder_id
    }

    #[cfg(test)]
    pub(crate) fn repo(&self) -> &Arc<dyn TokenUseRepo + Send + Sync> {
        &self.repo
    }

    #[cfg(test)]
    pub(crate) fn max_skew_secs(&self) -> i64 {
        self.max_skew_secs
    }

    pub(crate) async fn consume_id_jag(
        &self,
        org_id: &str,
        principal: &str,
        iss: &str,
        jti: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("id_jag", &[org_id, iss.trim(), jti.trim()])?;
        let record = OneTimeUse::new(org_id, principal, TokenUseKind::IdJag, key, exp_secs);
        self.consume_key(record, now_secs, || {
            api_denied("ID-JAG single-use jti replay rejected")
        })
        .await
    }

    /// Record a DPoP proof jti under the caller's organisation.
    ///
    /// Accepted deviation from server-wide `(jkt, jti)` tracking (RFC 9449 §11.1): replay rows stay
    /// scoped by `organisation_id` to preserve strict tenant RLS isolation without cross-tenant
    /// probing or DoS. Impact is bounded because every grant also binds an independent tenant
    /// credential and minted tokens carry `cnf.jkt`.
    pub(crate) async fn consume_dpop(
        &self,
        org_id: &str,
        principal: &str,
        verified: &VerifiedDpop,
        dpop_iat_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("dpop", &[org_id, &verified.jkt, &verified.jti])?;
        // A proof stays valid until now - iat > MAX_FEDERATION_TOKEN_TTL_SECS.
        let exp_secs = dpop_iat_secs
            .saturating_add(MAX_FEDERATION_TOKEN_TTL_SECS)
            .saturating_add(1);
        let record = OneTimeUse::new(org_id, principal, TokenUseKind::DpopProof, key, exp_secs);
        self.consume_key(record, now_secs, || {
            api_unauthorized("DPoP proof jti replayed")
        })
        .await
    }

    pub(crate) async fn consume_ssf_event(
        &self,
        org_id: &str,
        iss: &str,
        jti: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<ConsumedTokenUse, FedError> {
        let key = composite_digest("ssf", &[org_id, iss.trim(), jti.trim()])?;
        let record = OneTimeUse::new(org_id, iss, TokenUseKind::SsfEvent, key, exp_secs);
        self.consume_key_once(record, now_secs, || api_denied("SET jti replay rejected"))
            .await
    }

    /// Give back a record this request consumed but could not act on, so a retransmission of
    /// the same message is accepted instead of being rejected as a replay.
    pub(crate) async fn release(&self, consumed: ConsumedTokenUse) -> Result<(), FedError> {
        let ctx = org_ctx(&consumed.org_id)?;
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            repo.release_token_use(&ctx, consumed.kind, &consumed.key, consumed.expires_at_secs)
        })
        .await
        .map(|_| ())
    }

    pub(crate) async fn consume_workload_oidc(
        &self,
        org_id: &str,
        principal: &str,
        iss: &str,
        jti: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("oidc_enrol", &[org_id, iss.trim(), jti.trim()])?;
        let kind = TokenUseKind::WorkloadOidcEnrol;
        let record = OneTimeUse::new(org_id, principal, kind, key, exp_secs);
        self.consume_key(record, now_secs, || {
            api_denied("OIDC enrollment jti replay rejected")
        })
        .await
    }

    pub(crate) async fn consume_hardware_nonce(
        &self,
        org_id: &str,
        principal: &str,
        vendor: &str,
        nonce: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("hw_nonce", &[org_id, vendor.trim(), nonce.trim()])?;
        let kind = TokenUseKind::HardwareNonce;
        let record = OneTimeUse::new(org_id, principal, kind, key, exp_secs);
        self.consume_key(record, now_secs, || {
            api_denied("hardware attestation nonce replay rejected")
        })
        .await
    }

    pub(crate) fn prune_expired_once(&self, now_ms: i64) -> Result<Option<u64>, CodedError> {
        let outcome = self.jobs.acquire_lease(
            TOKEN_USE_PRUNE_LEASE,
            &self.holder_id,
            now_ms,
            self.lease_ttl_ms,
        )?;
        let fence = match outcome {
            LeaseAcquireOutcome::Contended { .. } => return Ok(None),
            LeaseAcquireOutcome::Acquired(lease) => match lease.state {
                LeaseState::Held { fence, .. } => fence,
                LeaseState::Vacant | LeaseState::Expired { .. } => return Ok(None),
            },
        };
        let res = self.repo.prune_expired_token_uses(now_ms / 1_000);
        let _ = self
            .jobs
            .release_lease(TOKEN_USE_PRUNE_LEASE, &self.holder_id, fence);
        res.map(Some)
    }

    async fn consume_key(
        &self,
        record: OneTimeUse<'_>,
        now_secs: i64,
        on_replay: impl FnOnce() -> FedError,
    ) -> Result<(), FedError> {
        self.consume_key_once(record, now_secs, on_replay)
            .await
            .map(|_| ())
    }

    /// Keep the record until the token's expiry plus the allowed clock skew, so a replica whose
    /// clock runs behind still finds it for as long as that replica would accept the token.
    async fn consume_key_once(
        &self,
        record: OneTimeUse<'_>,
        now_secs: i64,
        on_replay: impl FnOnce() -> FedError,
    ) -> Result<ConsumedTokenUse, FedError> {
        let OneTimeUse {
            org_id,
            principal,
            kind,
            key,
            exp_secs,
        } = record;
        let ctx = org_ctx(org_id)?;
        self.check_consume_rate(ctx.organisation_id().as_str(), kind, principal)
            .await?;
        let expires_at_secs = exp_secs.saturating_add(self.max_skew_secs);
        let repo = Arc::clone(&self.repo);
        let consumed_key = key.clone();
        let outcome = spawn_blocking_repo(move || {
            repo.consume_token_use(&ctx, kind, &key, expires_at_secs, now_secs)
        })
        .await?;
        match outcome {
            TokenConsumeOutcome::Accepted => Ok(ConsumedTokenUse {
                org_id: org_id.trim().to_owned(),
                kind,
                key: consumed_key,
                expires_at_secs,
            }),
            TokenConsumeOutcome::AlreadyUsed => Err(on_replay()),
        }
    }

    /// Draw on the caller's own bucket before the organisation's, so a client that floods
    /// one-time tokens is refused before it can spend its whole organisation's allowance.
    async fn check_consume_rate(
        &self,
        org: &str,
        kind: TokenUseKind,
        principal: &str,
    ) -> Result<(), FedError> {
        let bucket = composite_digest("principal", &[kind.as_str(), principal.trim()])?;
        let own = self
            .consume_limiter
            .check_with_limit(
                org,
                &bucket,
                TrafficClass::Critical,
                self.principal_consume_limit,
            )
            .await;
        if !own.allowed {
            return Err(api_rate_limited(
                "One-time token rate for this client exceeded.",
                own.reset_seconds,
            ));
        }
        let shared = self
            .consume_limiter
            .check(org, CONSUME_BUCKET_ORG, TrafficClass::Critical)
            .await;
        if !shared.allowed {
            return Err(api_rate_limited(
                "One-time token rate for this organisation exceeded.",
                shared.reset_seconds,
            ));
        }
        Ok(())
    }
}

impl FederationState {
    pub fn start_prune_worker(&self) {
        let ledger = self.ledger.clone();
        let interval_secs = ledger.prune_interval_secs;
        let jitter = deterministic_jitter_secs(&ledger.holder_id, ledger.prune_jitter_secs);
        let sleep_dur = Duration::from_secs(interval_secs.saturating_add(jitter));
        let stop = Arc::clone(&self.prune_stop);
        #[cfg(test)]
        self.prune_started
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(async move {
            loop {
                if stop.0.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                tokio::select! {
                    _ = stop.1.notified() => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
                if stop.0.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let worker_ledger = ledger.clone();
                let now_ms = Timestamp::now().as_millisecond();
                match tokio::task::spawn_blocking(move || worker_ledger.prune_expired_once(now_ms))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        tracing::warn!(
                            code = %err.code,
                            message = %err.message,
                            "Federation token_use_ledger expiry pruning failed"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "Federation token_use_ledger expiry pruning task panicked"
                        );
                    }
                }
            }
        });
    }

    pub(crate) fn stop_prune_worker(&self) {
        self.prune_stop
            .0
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.prune_stop.1.notify_waiters();
    }

    #[cfg(test)]
    pub(crate) fn is_prune_worker_active(&self) -> bool {
        self.prune_started.load(std::sync::atomic::Ordering::SeqCst)
            && !self.prune_stop.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

pub(super) fn org_ctx(org_id: &str) -> Result<SingleCtx, FedError> {
    OrgId::new(org_id.trim())
        .map(SingleCtx::new)
        .map_err(|e| api_denied(&e.message))
}

pub(super) fn composite_digest(tag: &str, parts: &[&str]) -> Result<String, FedError> {
    let encoded = serde_json::to_vec(&(tag, parts))
        .map_err(|e| api_internal(&format!("encode token ledger digest key: {e}")))?;
    Ok(grdr_crypto::sha256_hex(&encoded))
}

fn deterministic_jitter_secs(holder_id: &str, max_jitter_secs: u64) -> u64 {
    let digest = grdr_crypto::sha256_digest(holder_id.as_bytes());
    let head = digest
        .get(..8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .map_or(0, u64::from_le_bytes);
    head.checked_rem(max_jitter_secs.max(1)).unwrap_or(0)
}

pub(super) async fn spawn_blocking_repo<T, F>(work: F) -> Result<T, FedError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CodedError> + Send + 'static,
{
    let outcome = tokio::task::spawn_blocking(work).await.map_err(|err| {
        tracing::error!(error = %err, "Federation token use ledger worker failed");
        api_internal(LEDGER_UNAVAILABLE)
    })?;
    // Adapter errors carry SQL, table and server detail: log them, never return them.
    outcome.map_err(|err| {
        tracing::error!(
            code = %err.code,
            message = %err.message,
            "Federation token use ledger call failed"
        );
        api_internal(LEDGER_UNAVAILABLE)
    })
}
