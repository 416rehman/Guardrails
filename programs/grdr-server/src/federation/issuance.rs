// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks repeated under the lock that signs a token (`#598`).
//!
//! Token handlers validate under a read lock, release it while they wait on the shared ledger,
//! then sign under the write lock. A revocation or retirement can land in that gap, so the
//! signing step checks the instance and leases again before it issues anything.

use grdr_identity::attest::SponsorState;
use grdr_identity::spiffe::AgentLifecycle;

use super::runtime::api_denied;
use super::types::{FedError, FederationRuntime};

pub(super) struct IssuanceCheck<'a> {
    pub tenant_id: &'a str,
    pub agi_id: &'a str,
    /// The SPIFFE id the instance must still hold, when the caller bound one.
    pub spiffe_id: Option<&'a str>,
    /// Lease jtis that must still be present, unrevoked and unexpired on this replica.
    pub required_leases: &'a [&'a str],
    /// Token jtis that must not be revoked here; a lease issued elsewhere may be absent.
    pub unrevoked_jtis: &'a [&'a str],
    pub now_sec: i64,
}

pub(super) fn ensure_still_issuable(
    rt: &FederationRuntime,
    check: &IssuanceCheck<'_>,
) -> Result<(), FedError> {
    let tenant = rt
        .tenant(check.tenant_id)
        .ok_or_else(|| api_denied("tenant not initialized"))?;
    let inst = tenant
        .instances
        .get(check.agi_id)
        .ok_or_else(|| api_denied("authoritative agent instance not registered"))?;
    if inst.lifecycle != AgentLifecycle::Active
        || check
            .spiffe_id
            .is_some_and(|spiffe| inst.spiffe_id.as_str() != spiffe)
    {
        return Err(api_denied("agent instance lifecycle is not Active"));
    }
    if !inst
        .sponsor
        .as_ref()
        .is_some_and(|sponsor| sponsor.state == SponsorState::Active)
    {
        return Err(api_denied("agent instance lacks active sponsor"));
    }
    let lease_active = |jti: &str| {
        tenant
            .leases
            .iter()
            .any(|lease| lease.jti == jti && !lease.revoked && lease.expires_at > check.now_sec)
    };
    let lease_revoked = |jti: &str| {
        tenant
            .leases
            .iter()
            .any(|lease| lease.jti == jti && lease.revoked)
    };
    if !check.required_leases.iter().all(|jti| lease_active(jti))
        || check.unrevoked_jtis.iter().any(|jti| lease_revoked(jti))
    {
        return Err(api_denied("token revoked, expired, or untrusted"));
    }
    Ok(())
}
