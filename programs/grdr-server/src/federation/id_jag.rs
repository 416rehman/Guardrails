// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use grdr_identity::attest::SponsorState;
use grdr_identity::jwt_keys::{MAX_ACCESS_TOKEN_TTL_SECS, decode_unverified_claims};
use grdr_identity::spiffe::{AgentLifecycle, SpiffeId};
use grdr_identity::standards_adapters::{IdJagClaims, validate_id_jag_assertion};
use grdr_identity::token_exchange::{DpopCnfClaim, GrdrAccessClaims};
use jiff::Timestamp;
use uuid::Uuid;

use super::issuance::{IssuanceCheck, ensure_still_issuable};
use super::ledger_revocation::{RevokedTarget, RevokedTargetKind};
use super::oauth_token::{
    OAuthTokenRequest, OAuthTokenResponse, normalize_optional_id, record_tenant_lease,
    token_type_for_dpop, verify_optional_dpop_stateless,
};
use super::runtime::{api_bad_request, api_denied, tenant_trust_domain};
use super::types::{FedError, FederationRuntime, FederationState};

pub async fn handle_id_jag_grant(
    st: &FederationState,
    req: &OAuthTokenRequest,
    dpop_hdr: Option<&str>,
) -> Result<Json<OAuthTokenResponse>, FedError> {
    let assertion = req
        .assertion
        .as_deref()
        .ok_or_else(|| api_bad_request("assertion JWT required for ID-JAG jwt-bearer grant"))?;
    let resource = req
        .resource
        .as_deref()
        .ok_or_else(|| api_bad_request("RFC 8707 resource is required for ID-JAG exchange"))?;
    let device_id = normalize_optional_id(req.device_id.as_deref(), "device_id")?;
    let session_id = normalize_optional_id(req.session_id.as_deref(), "session_id")?
        .unwrap_or_else(|| format!("ses_{}", Uuid::now_v7().simple()));
    let now = Timestamp::now();
    let now_sec = now.as_second();

    let (verified_dpop, resolved_tenant, agi_id, spiffe, jag_claims, inst_sponsor_id, expected_aud) = {
        let rt = st.runtime.read().await;
        let expected_aud = rt.issuer_url.clone();
        let verified_dpop = verify_optional_dpop_stateless(
            &expected_aud,
            dpop_hdr,
            "POST",
            "/oauth2/token",
            None,
            now,
        )?;
        let probe_claims: IdJagClaims = decode_unverified_claims(assertion)
            .map_err(|_| api_denied("invalid ID-JAG assertion"))?;
        let spiffe_str = probe_claims
            .spiffe_id
            .as_deref()
            .ok_or_else(|| api_denied("ID-JAG assertion must include valid spiffe_id"))?;
        let spiffe = SpiffeId::parse(spiffe_str).map_err(|e| api_denied(&e.to_string()))?;
        let resolved_tenant = resolve_tenant_for_spiffe(&rt, spiffe.as_str())
            .ok_or_else(|| api_denied("ID-JAG SPIFFE trust domain has no active tenant"))?;
        let agi_id = spiffe
            .path()
            .strip_prefix("/agi/")
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| api_denied("ID-JAG spiffe_id must target /agi/<instance_id>"))?
            .to_owned();
        let (jag_claims, inst_sponsor_id) = verify_id_jag_grant_state(
            &rt,
            &resolved_tenant,
            &agi_id,
            &spiffe,
            &probe_claims.iss,
            assertion,
            &expected_aud,
            resource,
            now,
        )?;
        (
            verified_dpop,
            resolved_tenant,
            agi_id,
            spiffe,
            jag_claims,
            inst_sponsor_id,
            expected_aud,
        )
    };

    // The proof goes first: a client makes a new one cheaply, while a replay or 429 after the
    // assertion was consumed would burn an assertion the client cannot replace.
    if let Some((ref verified, dpop_iat)) = verified_dpop {
        st.ledger
            .consume_dpop(&resolved_tenant, &agi_id, verified, dpop_iat, now_sec)
            .await?;
    }

    // Check target revocations before consuming the assertion so a revoked target fails
    // without burning the client's assertion.
    let mut targets = vec![
        RevokedTarget::new(RevokedTargetKind::Instance, &agi_id),
        RevokedTarget::new(RevokedTargetKind::Session, &session_id),
        RevokedTarget::new(RevokedTargetKind::Sponsor, &inst_sponsor_id),
        RevokedTarget::new(RevokedTargetKind::Sponsor, &jag_claims.sub),
    ];
    if let Some(ref dev_id) = device_id {
        targets.push(RevokedTarget::new(RevokedTargetKind::Device, dev_id));
    }
    if st
        .ledger
        .is_targets_revoked(&resolved_tenant, &targets, now_sec)
        .await?
    {
        return Err(api_denied(
            "ID-JAG target instance, session, sponsor, or device is revoked",
        ));
    }

    st.ledger
        .consume_id_jag(
            &resolved_tenant,
            &agi_id,
            &jag_claims.iss,
            &jag_claims.jti,
            jag_claims.exp,
            now_sec,
        )
        .await?;

    let mut rt = st.runtime.write().await;
    // The ledger wait released the lock: re-check the trust domain, IdP key, instance and sponsor.
    let (_, latest_sponsor_id) = verify_id_jag_grant_state(
        &rt,
        &resolved_tenant,
        &agi_id,
        &spiffe,
        &jag_claims.iss,
        assertion,
        &expected_aud,
        resource,
        now,
    )?;
    if latest_sponsor_id != inst_sponsor_id {
        return Err(api_denied("ID-JAG target instance sponsor changed"));
    }
    let spiffe_str = spiffe.as_str().to_owned();
    ensure_still_issuable(
        &rt,
        &IssuanceCheck {
            tenant_id: &resolved_tenant,
            agi_id: &agi_id,
            spiffe_id: Some(&spiffe_str),
            required_leases: &[],
            unrevoked_jtis: &[],
            now_sec,
        },
    )?;
    let ttl = jag_claims
        .exp
        .saturating_sub(now_sec)
        .clamp(1, MAX_ACCESS_TOKEN_TTL_SECS);
    let new_jti = format!("jti_{}", Uuid::now_v7().simple());
    let dpop_jkt = verified_dpop.as_ref().map(|(v, _)| v.jkt.clone());
    let access = GrdrAccessClaims {
        iss: expected_aud,
        sub: jag_claims.sub.clone(),
        aud: resource.to_owned(),
        iat: now_sec,
        exp: now_sec.saturating_add(ttl),
        jti: new_jti.clone(),
        client_id: jag_claims.client_id,
        scope: jag_claims.scope.clone(),
        agi_id: agi_id.clone(),
        spiffe_id: spiffe_str,
        session_id: session_id.clone(),
        device_id: device_id.clone(),
        sponsor_id: inst_sponsor_id.clone(),
        act: None,
        cnf: dpop_jkt.clone().map(|jkt| DpopCnfClaim { jkt }),
    };
    let jwt = rt
        .key_ring
        .sign_jwt("at+jwt", &access)
        .map_err(|e| api_bad_request(&e.to_string()))?;
    let max_leases = rt.limits.federation.max_leases;
    {
        let tenant = rt.tenant_mut(&resolved_tenant);
        record_tenant_lease(
            tenant,
            max_leases,
            &new_jti,
            &agi_id,
            &session_id,
            device_id.as_deref(),
            &inst_sponsor_id,
            access.exp,
            now_sec,
        )?;
    }
    st.persist_runtime(&rt)?;
    st.app
        .bind_session_sponsor(&resolved_tenant, &session_id, &inst_sponsor_id);

    Ok(Json(OAuthTokenResponse {
        access_token: jwt,
        token_type: token_type_for_dpop(dpop_jkt.as_deref()),
        expires_in: ttl,
        jti: new_jti,
        scope: access.scope,
        sub: jag_claims.sub,
        cnf_jkt: dpop_jkt,
    }))
}

#[allow(clippy::too_many_arguments)]
fn verify_id_jag_grant_state(
    rt: &FederationRuntime,
    tenant_id: &str,
    agi_id: &str,
    spiffe: &SpiffeId,
    issuer: &str,
    assertion: &str,
    expected_aud: &str,
    resource: &str,
    now: Timestamp,
) -> Result<(IdJagClaims, String), FedError> {
    if rt.issuer_url != expected_aud
        || resolve_tenant_for_spiffe(rt, spiffe.as_str()).as_deref() != Some(tenant_id)
    {
        return Err(api_denied(
            "ID-JAG SPIFFE trust domain has no active tenant",
        ));
    }
    let tenant = rt
        .tenant(tenant_id)
        .ok_or_else(|| api_denied("resolved tenant not initialized"))?;
    if !tenant
        .trusted_spiffe_domains
        .contains(spiffe.trust_domain())
    {
        return Err(api_denied(
            "ID-JAG SPIFFE trust domain not trusted by tenant",
        ));
    }
    let keys = tenant
        .trusted_idp_keys_by_issuer
        .get(issuer)
        .ok_or_else(|| api_denied("ID-JAG issuer is not registered for this organisation"))?;
    let verified = validate_id_jag_assertion(
        keys,
        std::slice::from_ref(&issuer.to_owned()),
        assertion,
        expected_aud,
        resource,
        now,
    )
    .map_err(|e| api_denied(&e.to_string()))?;
    let inst = tenant
        .instances
        .get(agi_id)
        .ok_or_else(|| api_denied("ID-JAG target agent instance not registered"))?;
    if inst.lifecycle != AgentLifecycle::Active {
        return Err(api_denied("ID-JAG target instance is not Active"));
    }
    let sponsor = inst
        .sponsor
        .as_ref()
        .filter(|sp| sp.state == SponsorState::Active)
        .ok_or_else(|| api_denied("ID-JAG target instance lacks active sponsor"))?;
    Ok((verified, sponsor.sponsor_id.clone()))
}

pub(super) fn resolve_tenant_for_spiffe(
    rt: &FederationRuntime,
    spiffe_raw: &str,
) -> Option<String> {
    let parsed = SpiffeId::parse(spiffe_raw).ok()?;
    let dom = parsed.trust_domain();
    let mut matches = rt
        .tenants
        .keys()
        .filter(|tid| tenant_trust_domain(tid) == dom);
    let tenant = matches.next()?;
    matches.next().is_none().then(|| tenant.clone())
}
