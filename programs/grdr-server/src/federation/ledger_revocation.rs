// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Revocation by token id and by target in the shared ledger (`#598`). Leases stay on the replica
//! that issued them, so a revocation names its session, instance, device or sponsor too.

use std::sync::Arc;

use grdr_identity::jwt_keys::MAX_ACCESS_TOKEN_TTL_SECS;
use grdr_identity::token_exchange::GrdrAccessClaims;
use grdr_ports::{TokenRevocationQuery, TokenUseKind, validate_token_use_jti};

use super::ledger::{TokenUseLedger, composite_digest, org_ctx, spawn_blocking_repo};
use super::runtime::api_denied;
use super::types::{ActiveServerLease, FedError};

/// What a revocation names. Every token bound to it and issued up to the revocation is refused
/// on every replica, whether or not that replica holds the token's lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevokedTargetKind {
    Session,
    Instance,
    Device,
    Sponsor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokedTarget {
    pub kind: RevokedTargetKind,
    pub id: String,
}

/// The session, instance, device and sponsors an access token is bound to; an empty id is unknown.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TokenBinding<'a> {
    pub session_id: &'a str,
    pub instance_agi_id: &'a str,
    pub device_id: Option<&'a str>,
    pub sponsor_id: &'a str,
    pub lease_sponsor_id: Option<&'a str>,
    pub subject_id: Option<&'a str>,
    pub live_sponsor_id: Option<&'a str>,
}

/// An access token checked against the deny list.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AccessTokenCheck<'a> {
    pub jti: &'a str,
    pub iat: i64,
    pub binding: TokenBinding<'a>,
}

impl RevokedTarget {
    pub(crate) fn new(kind: RevokedTargetKind, id: &str) -> Self {
        Self {
            kind,
            id: id.to_owned(),
        }
    }
}

impl<'a> TokenBinding<'a> {
    pub(crate) fn of_claims(
        claims: &'a GrdrAccessClaims,
        lease: Option<&'a ActiveServerLease>,
        live_sponsor_id: Option<&'a str>,
    ) -> Self {
        Self {
            session_id: &claims.session_id,
            instance_agi_id: &claims.agi_id,
            device_id: claims
                .device_id
                .as_deref()
                .or_else(|| lease.and_then(|l| l.device_id.as_deref())),
            sponsor_id: &claims.sponsor_id,
            lease_sponsor_id: lease.map(|l| l.sponsor_id.as_str()),
            subject_id: Some(&claims.sub),
            live_sponsor_id,
        }
    }

    pub(crate) fn targets(self) -> Vec<RevokedTarget> {
        let mut out = Vec::new();
        for (kind, id) in self.pairs() {
            if !id.trim().is_empty() {
                let target = RevokedTarget::new(kind, id);
                if !out.contains(&target) {
                    out.push(target);
                }
            }
        }
        out
    }

    fn pairs(self) -> [(RevokedTargetKind, &'a str); 7] {
        [
            (RevokedTargetKind::Session, self.session_id),
            (RevokedTargetKind::Instance, self.instance_agi_id),
            (RevokedTargetKind::Device, self.device_id.unwrap_or("")),
            (RevokedTargetKind::Sponsor, self.sponsor_id),
            (
                RevokedTargetKind::Sponsor,
                self.lease_sponsor_id.unwrap_or(""),
            ),
            (RevokedTargetKind::Sponsor, self.subject_id.unwrap_or("")),
            (
                RevokedTargetKind::Sponsor,
                self.live_sponsor_id.unwrap_or(""),
            ),
        ]
    }
}

impl<'a> AccessTokenCheck<'a> {
    pub(crate) fn of_claims(
        claims: &'a GrdrAccessClaims,
        lease: Option<&'a ActiveServerLease>,
        live_sponsor_id: Option<&'a str>,
    ) -> Self {
        Self {
            jti: &claims.jti,
            iat: claims.iat,
            binding: TokenBinding::of_claims(claims, lease, live_sponsor_id),
        }
    }
}

impl TokenUseLedger {
    /// Record revoked token ids and revoked targets in one transaction. A target record refuses
    /// every token bound to it and issued up to `now_secs` plus the allowed clock skew, so the
    /// revocation holds on a replica that has never seen the token's lease.
    pub(crate) async fn revoke(
        &self,
        org_id: &str,
        jtis: &[(String, i64)],
        targets: &[RevokedTarget],
        now_secs: i64,
    ) -> Result<(), FedError> {
        let ctx = org_ctx(org_id)?;
        let org = ctx.organisation_id().as_str();
        let target_expiry = now_secs
            .saturating_add(self.max_skew_secs)
            .saturating_add(self.target_floor_offset());
        let mut rows: Vec<(TokenUseKind, String, i64)> = jtis
            .iter()
            .map(|(jti, exp)| {
                (
                    TokenUseKind::RevokedJti,
                    jti.trim().to_owned(),
                    exp.saturating_add(self.max_skew_secs),
                )
            })
            .collect();
        for target in targets.iter().filter(|t| !t.id.trim().is_empty()) {
            let key = target_key(org, target.kind, &target.id)?;
            rows.push((TokenUseKind::RevokedTarget, key, target_expiry));
        }
        if rows.is_empty() {
            return Ok(());
        }
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            let batch: Vec<(TokenUseKind, &str, i64)> = rows
                .iter()
                .map(|(kind, key, exp)| (*kind, key.as_str(), *exp))
                .collect();
            repo.record_token_revocations(&ctx, &batch)
        })
        .await
    }

    /// Whether an access token is revoked by its id or by its session, instance, device or
    /// sponsor. Callers accept only tokens that live at most `MAX_ACCESS_TOKEN_TTL_SECS`.
    pub(crate) async fn is_access_token_revoked(
        &self,
        org_id: &str,
        token: &AccessTokenCheck<'_>,
        now_secs: i64,
    ) -> Result<bool, FedError> {
        let jti = token.jti.trim().to_owned();
        if validate_token_use_jti(&jti).is_err() {
            return Err(api_denied("invalid token jti"));
        }
        let ctx = org_ctx(org_id)?;
        let org = ctx.organisation_id().as_str();
        let keys = encode_target_keys(org, &token.binding.pairs())?;
        let target_floor_secs = token.iat.saturating_add(self.target_floor_offset());
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            let target_keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            repo.is_token_revoked(
                &ctx,
                &TokenRevocationQuery {
                    jti: Some(&jti),
                    now_secs,
                    target_keys: &target_keys,
                    target_floor_secs,
                },
            )
        })
        .await
    }

    /// Whether any target in `targets` carries an active revocation at or after `floor_secs`.
    /// Passing `floor_secs = now_secs` checks whether a target is currently blocked from minting
    /// new tokens across replicas during the target revocation window.
    pub(crate) async fn is_targets_revoked(
        &self,
        org_id: &str,
        targets: &[RevokedTarget],
        floor_secs: i64,
    ) -> Result<bool, FedError> {
        let ctx = org_ctx(org_id)?;
        let org = ctx.organisation_id().as_str();
        let pairs: Vec<(RevokedTargetKind, &str)> =
            targets.iter().map(|t| (t.kind, t.id.as_str())).collect();
        let keys = encode_target_keys(org, &pairs)?;
        if keys.is_empty() {
            return Ok(false);
        }
        let repo = Arc::clone(&self.repo);
        spawn_blocking_repo(move || {
            let target_keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            repo.is_token_revoked(
                &ctx,
                &TokenRevocationQuery {
                    jti: None,
                    now_secs: floor_secs,
                    target_keys: &target_keys,
                    target_floor_secs: floor_secs,
                },
            )
        })
        .await
    }

    /// A target record expires at `revoked_before + offset` and a token is refused while
    /// `iat + offset` is at or below that expiry, that is exactly when `iat <= revoked_before`.
    /// The record outlives every token it refuses by the skew a slow replica needs.
    fn target_floor_offset(&self) -> i64 {
        MAX_ACCESS_TOKEN_TTL_SECS.saturating_add(self.max_skew_secs)
    }
}

fn encode_target_keys(
    org: &str,
    pairs: &[(RevokedTargetKind, &str)],
) -> Result<Vec<String>, FedError> {
    let mut keys = Vec::with_capacity(pairs.len());
    for &(kind, id) in pairs {
        if !id.trim().is_empty() {
            let key = target_key(org, kind, id)?;
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    Ok(keys)
}

fn target_key(org: &str, kind: RevokedTargetKind, id: &str) -> Result<String, FedError> {
    let tag = match kind {
        RevokedTargetKind::Session => "session",
        RevokedTargetKind::Instance => "instance",
        RevokedTargetKind::Device => "device",
        RevokedTargetKind::Sponsor => "sponsor",
    };
    composite_digest("revoked_target", &[org, tag, id.trim()])
}
