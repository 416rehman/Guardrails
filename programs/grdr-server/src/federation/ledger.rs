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
    TokenUseRepo, validate_token_use_jti,
};
use grdr_schema::limits::LimitsConfig;

use crate::routes::rest::rate_limit::{RateLimitConfig, TenantRateLimiter, TrafficClass};
use crate::store::AppState;

use super::runtime::{api_denied, api_internal, api_rate_limited, api_unauthorized};
use super::types::{FedError, FederationState};

pub(crate) const TOKEN_USE_PRUNE_LEASE: &str = "federation.token_use_prune";
const CONSUME_WINDOW_SECS: i64 = 60;
const CONSUME_BUCKET_PRINCIPAL: &str = "token_use";

#[derive(Clone)]
pub struct TokenUseLedger {
    repo: Arc<dyn TokenUseRepo + Send + Sync>,
    jobs: Arc<dyn JobPort + Send + Sync>,
    consume_limiter: TenantRateLimiter,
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

    pub(crate) async fn consume_id_jag(
        &self,
        org_id: &str,
        iss: &str,
        jti: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("id_jag", &[org_id, iss.trim(), jti.trim()])?;
        let expires_at = exp_secs.max(now_secs.saturating_add(1));
        self.consume_key(
            org_id,
            TokenUseKind::IdJag,
            key,
            expires_at,
            now_secs,
            || api_denied("ID-JAG single-use jti replay rejected"),
        )
        .await
    }

    pub(crate) async fn is_dpop_used(
        &self,
        org_id: &str,
        verified: &VerifiedDpop,
        now_secs: i64,
    ) -> Result<bool, FedError> {
        let key = composite_digest("dpop", &[org_id, &verified.jkt, &verified.jti])?;
        let ctx = org_ctx(org_id)?;
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            repo.is_token_use_active(&ctx, TokenUseKind::DpopProof, &key, now_secs)
        })
        .await
    }

    pub(crate) async fn consume_dpop(
        &self,
        org_id: &str,
        verified: &VerifiedDpop,
        dpop_iat_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("dpop", &[org_id, &verified.jkt, &verified.jti])?;
        // A proof stays valid until now - iat > MAX_FEDERATION_TOKEN_TTL_SECS.
        let expires_at = dpop_iat_secs
            .saturating_add(MAX_FEDERATION_TOKEN_TTL_SECS)
            .saturating_add(1)
            .max(now_secs.saturating_add(1));
        self.consume_key(
            org_id,
            TokenUseKind::DpopProof,
            key,
            expires_at,
            now_secs,
            || api_unauthorized("DPoP proof jti replayed"),
        )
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
        let expires_at = exp_secs.max(now_secs.saturating_add(1));
        self.consume_key_once(
            org_id,
            TokenUseKind::SsfEvent,
            key,
            expires_at,
            now_secs,
            || api_denied("SET jti replay rejected"),
        )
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
        iss: &str,
        jti: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("oidc_enrol", &[org_id, iss.trim(), jti.trim()])?;
        let expires_at = exp_secs.max(now_secs.saturating_add(1));
        self.consume_key(
            org_id,
            TokenUseKind::WorkloadOidcEnrol,
            key,
            expires_at,
            now_secs,
            || api_denied("OIDC enrollment jti replay rejected"),
        )
        .await
    }

    pub(crate) async fn consume_hardware_nonce(
        &self,
        org_id: &str,
        vendor: &str,
        nonce: &str,
        exp_secs: i64,
        now_secs: i64,
    ) -> Result<(), FedError> {
        let key = composite_digest("hw_nonce", &[org_id, vendor.trim(), nonce.trim()])?;
        let expires_at = exp_secs.max(now_secs.saturating_add(1));
        self.consume_key(
            org_id,
            TokenUseKind::HardwareNonce,
            key,
            expires_at,
            now_secs,
            || api_denied("hardware attestation nonce replay rejected"),
        )
        .await
    }

    pub(crate) async fn revoke_jtis(
        &self,
        org_id: &str,
        revoked: &[(String, i64)],
        now_secs: i64,
    ) -> Result<(), FedError> {
        if revoked.is_empty() {
            return Ok(());
        }
        let ctx = org_ctx(org_id)?;
        let batch = revoked.to_vec();
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            let trimmed: Vec<(&str, i64)> = batch
                .iter()
                .map(|(jti, expires_at)| (jti.trim(), *expires_at))
                .collect();
            repo.record_token_revocations(&ctx, &trimmed, now_secs)
        })
        .await
    }

    pub(crate) async fn is_jti_revoked(
        &self,
        org_id: &str,
        jti: &str,
        now_secs: i64,
    ) -> Result<bool, FedError> {
        let trimmed = jti.trim();
        if validate_token_use_jti(trimmed).is_err() {
            return Err(api_denied("invalid token jti"));
        }
        let ctx = org_ctx(org_id)?;
        let jti_owned = trimmed.to_owned();
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            repo.is_token_use_active(&ctx, TokenUseKind::RevokedJti, &jti_owned, now_secs)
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
        org_id: &str,
        kind: TokenUseKind,
        key: String,
        expires_at_secs: i64,
        now_secs: i64,
        on_replay: impl FnOnce() -> FedError,
    ) -> Result<(), FedError> {
        self.consume_key_once(org_id, kind, key, expires_at_secs, now_secs, on_replay)
            .await
            .map(|_| ())
    }

    async fn consume_key_once(
        &self,
        org_id: &str,
        kind: TokenUseKind,
        key: String,
        expires_at_secs: i64,
        now_secs: i64,
        on_replay: impl FnOnce() -> FedError,
    ) -> Result<ConsumedTokenUse, FedError> {
        let ctx = org_ctx(org_id)?;
        let decision = self
            .consume_limiter
            .check(
                ctx.organisation_id().as_str(),
                CONSUME_BUCKET_PRINCIPAL,
                TrafficClass::Critical,
            )
            .await;
        if !decision.allowed {
            return Err(api_rate_limited(
                "One-time token rate for this organisation exceeded.",
                decision.reset_seconds,
            ));
        }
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
}

impl FederationState {
    pub fn start_prune_worker(&self) {
        let ledger = self.ledger.clone();
        let interval_secs = ledger.prune_interval_secs;
        let jitter = deterministic_jitter_secs(&ledger.holder_id, ledger.prune_jitter_secs);
        let sleep_dur = Duration::from_secs(interval_secs.saturating_add(jitter));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(sleep_dur).await;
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
}

fn org_ctx(org_id: &str) -> Result<SingleCtx, FedError> {
    OrgId::new(org_id.trim())
        .map(SingleCtx::new)
        .map_err(|e| api_denied(&e.message))
}

fn composite_digest(tag: &str, parts: &[&str]) -> Result<String, FedError> {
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

async fn spawn_blocking_repo<T, F>(work: F) -> Result<T, FedError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CodedError> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| api_internal(&format!("token use ledger worker failed: {e}")))?
        .map_err(|e| api_internal(&e.to_string()))
}
