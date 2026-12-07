// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use grdr_crypto::constant_time_eq;
use grdr_identity::attest::SponsorState;
use grdr_identity::broker_types::Ceiling;
use grdr_identity::ceiling_ref::{CeilingProbe, verify_no_widening};
use grdr_identity::jwt_keys::MAX_ACCESS_TOKEN_TTL_SECS;
use grdr_identity::spiffe::{AgentLifecycle, SpiffeId};
use grdr_identity::token_exchange::{
    GrdrAccessClaims, TokenExchangeRequest, TokenExchangeService, VerifiedDpop,
};
use jiff::Timestamp;

use super::id_jag::resolve_tenant_for_spiffe;
use super::issuance::{IssuanceCheck, ensure_still_issuable};
use super::ledger_revocation::{AccessTokenCheck, TokenBinding};
use super::oauth_token::{
    OAuthTokenRequest, OAuthTokenResponse, record_tenant_lease, token_type_for_dpop,
    verify_optional_dpop_stateless,
};
use super::runtime::{api_bad_request, api_denied, api_unauthorized};
use super::types::{ActiveServerLease, FedError, FederationRuntime, FederationState};

struct ActorExchangeContext {
    claims: GrdrAccessClaims,
    lease: ActiveServerLease,
    sponsor_id: String,
    spiffe_domain: String,
}

pub async fn handle_token_exchange(
    st: &FederationState,
    req: &OAuthTokenRequest,
    dpop_hdr: Option<&str>,
) -> Result<Json<OAuthTokenResponse>, FedError> {
    let subject_jwt = req
        .subject_token
        .as_deref()
        .ok_or_else(|| api_bad_request("subject_token required for token-exchange"))?;
    let now = Timestamp::now();
    let now_sec = now.as_second();

    let (
        verified_dpop,
        subject_claims,
        tenant_id,
        expected_issuer,
        subject_domain,
        actor_check,
        parent_ceiling,
        svc,
        ex_req,
        sponsor_id,
        subject_lease,
    ) = {
        let rt = st.runtime.read().await;
        let expected_issuer = rt.issuer_url.clone();
        let verified_dpop = verify_optional_dpop_stateless(
            &expected_issuer,
            dpop_hdr,
            "POST",
            "/oauth2/token",
            Some(subject_jwt),
            now,
        )?;
        let subject_claims: GrdrAccessClaims = rt
            .key_ring
            .verify_jwt(subject_jwt, Some("at+jwt"))
            .map_err(|e| api_unauthorized(&e.to_string()))?;
        subject_claims
            .validate_binding_claims()
            .map_err(|e| api_denied(&e.to_string()))?;
        if subject_claims.iss != expected_issuer
            || subject_claims.aud != expected_issuer
            || subject_claims.iat > now_sec.saturating_add(rt.limits.max_skew_secs)
            || subject_claims.exp.saturating_sub(subject_claims.iat) > MAX_ACCESS_TOKEN_TTL_SECS
        {
            return Err(api_denied("subject token revoked or untrusted"));
        }
        if let Some(ref cnf) = subject_claims.cnf {
            let matches = verified_dpop
                .as_ref()
                .is_some_and(|(v, _)| constant_time_eq(v.jkt.as_bytes(), cnf.jkt.as_bytes()));
            if !matches {
                return Err(api_unauthorized(
                    "DPoP proof matching subject cnf.jkt is required",
                ));
            }
        }

        let subject_spiffe = SpiffeId::parse(&subject_claims.spiffe_id)
            .map_err(|_| api_denied("subject SPIFFE domain has no active tenant"))?;
        let subject_domain = subject_spiffe.trust_domain().to_owned();
        let tenant_id = resolve_tenant_for_spiffe(&rt, &subject_claims.spiffe_id)
            .ok_or_else(|| api_denied("subject SPIFFE domain has no active tenant"))?;
        let actor_check = match req.actor_token.as_deref() {
            Some(actor_jwt) => Some(validate_actor_token(
                &rt,
                &tenant_id,
                actor_jwt,
                &expected_issuer,
                verified_dpop.as_ref(),
                now_sec,
            )?),
            None => None,
        };
        let actor_subject = actor_check.as_ref().map_or_else(
            || subject_claims.spiffe_id.clone(),
            |a| a.claims.spiffe_id.clone(),
        );

        let (parent_ceiling, trusted_domains, sponsor_id, subject_lease) = {
            let tenant = rt
                .tenant(&tenant_id)
                .ok_or_else(|| api_denied("tenant not initialized"))?;
            if !tenant.trusted_spiffe_domains.contains(&subject_domain) {
                return Err(api_denied("subject SPIFFE trust domain not trusted"));
            }
            let inst = tenant
                .instances
                .get(&subject_claims.agi_id)
                .ok_or_else(|| api_denied("authoritative agent instance not registered"))?;
            if inst.lifecycle != AgentLifecycle::Active
                || inst.spiffe_id.as_str() != subject_claims.spiffe_id
            {
                return Err(api_denied("agent instance lifecycle is not Active"));
            }
            let sponsor = inst
                .sponsor
                .as_ref()
                .filter(|sp| sp.state == SponsorState::Active)
                .ok_or_else(|| api_denied("agent instance lacks active sponsor"))?;
            let ceiling = tenant
                .instance_ceilings
                .get(&subject_claims.agi_id)
                .cloned()
                .ok_or_else(|| api_denied("instance lacks server-stored ceiling"))?;
            let auth_lease = tenant
                .leases
                .iter()
                .rev()
                .find(|lease| {
                    !lease.revoked
                        && lease.expires_at > now_sec
                        && lease.jti == subject_claims.jti
                        && lease.instance_agi_id == subject_claims.agi_id
                        && lease.session_id == subject_claims.session_id
                        && lease.device_id == subject_claims.device_id
                })
                .ok_or_else(|| api_denied("subject token has no active lease"))?;
            (
                ceiling,
                tenant.trusted_spiffe_domains.clone(),
                sponsor.sponsor_id.clone(),
                auth_lease.clone(),
            )
        };

        let dpop_jkt = verified_dpop.as_ref().map(|(v, _)| v.jkt.clone());
        let svc = TokenExchangeService {
            issuer: expected_issuer.clone(),
            trusted_spiffe_domains: trusted_domains,
        };
        let ex_req = TokenExchangeRequest {
            subject_claims: subject_claims.clone(),
            requested_audience: req
                .resource
                .clone()
                .unwrap_or_else(|| expected_issuer.clone()),
            requested_scope: req.scope.clone().unwrap_or(subject_claims.scope.clone()),
            actor_subject,
            parent_ceiling: parent_ceiling.clone(),
            child_ceiling: parent_ceiling.clone(),
            requested_ttl_secs: req.requested_ttl_secs.unwrap_or(300),
            federated_trust_domain: req.federated_trust_domain.clone(),
            dpop_jkt,
        };
        (
            verified_dpop,
            subject_claims,
            tenant_id,
            expected_issuer,
            subject_domain,
            actor_check,
            parent_ceiling,
            svc,
            ex_req,
            sponsor_id,
            subject_lease,
        )
    };

    let subject_check =
        AccessTokenCheck::of_claims(&subject_claims, Some(&subject_lease), Some(&sponsor_id));
    let subject_revoked = st
        .ledger
        .is_access_token_revoked(&tenant_id, &subject_check, now_sec)
        .await?;
    let actor_binding = actor_check.as_ref().map(|actor| {
        TokenBinding::of_claims(&actor.claims, Some(&actor.lease), Some(&actor.sponsor_id))
    });
    // The actor lease was matched in the subject's tenant, so its revocation is recorded there.
    if let (Some(actor), Some(binding)) = (&actor_check, &actor_binding)
        && st
            .ledger
            .is_access_token_revoked(
                &tenant_id,
                &AccessTokenCheck {
                    jti: &actor.claims.jti,
                    iat: actor.claims.iat,
                    binding: *binding,
                },
                now_sec,
            )
            .await?
    {
        return Err(api_denied("actor_token revoked, expired, or untrusted"));
    }
    let mut signing_targets = subject_check.binding.targets();
    if let Some(binding) = actor_binding {
        for target in binding.targets() {
            if !signing_targets.contains(&target) {
                signing_targets.push(target);
            }
        }
    }
    if st
        .ledger
        .is_targets_revoked(&tenant_id, &signing_targets, now_sec)
        .await?
    {
        return Err(api_denied(
            "subject or actor target revoked on shared ledger",
        ));
    }
    let (mut new_claims, intersected) = svc
        .exchange_stateless(&ex_req, subject_revoked, now)
        .map_err(|e| api_denied(&e.to_string()))?;
    run_ceiling_probe(&parent_ceiling, &parent_ceiling, &intersected)?;

    if let Some((ref verified, dpop_iat)) = verified_dpop {
        st.ledger
            .consume_dpop(
                &tenant_id,
                &subject_claims.agi_id,
                verified,
                dpop_iat,
                now_sec,
            )
            .await?;
    }
    let dpop_jkt = ex_req.dpop_jkt;
    let ttl = new_claims.exp.saturating_sub(new_claims.iat);
    let mut rt = st.runtime.write().await;
    if rt.issuer_url != expected_issuer
        || resolve_tenant_for_spiffe(&rt, &subject_claims.spiffe_id).as_deref()
            != Some(tenant_id.as_str())
        || actor_check.as_ref().is_some_and(|actor| {
            resolve_tenant_for_spiffe(&rt, &actor.claims.spiffe_id).as_deref()
                != Some(tenant_id.as_str())
        })
    {
        return Err(api_denied("tenant trust anchor or issuer changed"));
    }
    {
        let tenant = rt
            .tenant(&tenant_id)
            .ok_or_else(|| api_denied("tenant not initialized"))?;
        if !tenant.trusted_spiffe_domains.contains(&subject_domain)
            || ex_req
                .federated_trust_domain
                .as_deref()
                .is_some_and(|dom| !tenant.trusted_spiffe_domains.contains(dom))
            || actor_check
                .as_ref()
                .is_some_and(|actor| !tenant.trusted_spiffe_domains.contains(&actor.spiffe_domain))
        {
            return Err(api_denied("SPIFFE trust domain no longer trusted"));
        }
        let subject_sponsor_now = tenant
            .instances
            .get(&subject_claims.agi_id)
            .and_then(|inst| inst.sponsor.as_ref())
            .map(|sp| sp.sponsor_id.as_str());
        if subject_sponsor_now != Some(sponsor_id.as_str()) {
            return Err(api_denied("subject instance sponsor changed"));
        }
        if let Some(ref actor) = actor_check {
            let actor_sponsor_now = tenant
                .instances
                .get(&actor.lease.instance_agi_id)
                .and_then(|inst| inst.sponsor.as_ref())
                .map(|sp| sp.sponsor_id.as_str());
            if actor_sponsor_now != Some(actor.sponsor_id.as_str()) {
                return Err(api_denied("actor instance sponsor changed"));
            }
        }
    }
    ensure_still_issuable(
        &rt,
        &IssuanceCheck {
            tenant_id: &tenant_id,
            agi_id: &subject_claims.agi_id,
            spiffe_id: Some(&subject_claims.spiffe_id),
            required_leases: &[subject_claims.jti.as_str()],
            unrevoked_jtis: &[],
            now_sec,
        },
    )?;
    if let Some(ref actor) = actor_check {
        ensure_still_issuable(
            &rt,
            &IssuanceCheck {
                tenant_id: &tenant_id,
                agi_id: &actor.lease.instance_agi_id,
                spiffe_id: Some(&actor.claims.spiffe_id),
                required_leases: &[actor.lease.jti.as_str()],
                unrevoked_jtis: &[],
                now_sec,
            },
        )?;
    }
    new_claims.sponsor_id = sponsor_id.clone();
    let jwt = rt
        .key_ring
        .sign_jwt("at+jwt", &new_claims)
        .map_err(|e| api_bad_request(&e.to_string()))?;
    let max_leases = rt.limits.federation.max_leases;
    let tenant = rt.tenant_mut(&tenant_id);
    record_tenant_lease(
        tenant,
        max_leases,
        &new_claims.jti,
        &new_claims.agi_id,
        &subject_lease.session_id,
        subject_lease.device_id.as_deref(),
        &sponsor_id,
        new_claims.exp,
        now_sec,
    )?;
    st.persist_runtime(&rt)?;
    st.app
        .bind_session_sponsor(&tenant_id, &subject_lease.session_id, &sponsor_id);

    Ok(Json(OAuthTokenResponse {
        access_token: jwt,
        token_type: token_type_for_dpop(dpop_jkt.as_deref()),
        expires_in: ttl,
        jti: new_claims.jti,
        scope: new_claims.scope,
        sub: new_claims.sub,
        cnf_jkt: dpop_jkt,
    }))
}

fn run_ceiling_probe(
    parent: &Ceiling,
    child: &Ceiling,
    intersected: &Ceiling,
) -> Result<(), FedError> {
    if let Some(cls) = intersected.allowed_classes.iter().next().copied()
        && let Some(acc) = intersected.allowed_accounts.iter().next()
        && let Some(act) = intersected.allowed_actions.iter().next()
        && let Some(pref) = intersected.allowed_resource_prefixes.first()
    {
        let probe = CeilingProbe {
            class: cls,
            account_id: acc,
            action: act,
            resource: pref,
            depth: 0,
        };
        verify_no_widening(parent, child, intersected, &probe)
            .map_err(|e| api_denied(&e.to_string()))?;
    }
    Ok(())
}

fn validate_actor_token(
    rt: &FederationRuntime,
    tenant_id: &str,
    actor_jwt: &str,
    expected_issuer: &str,
    verified_dpop: Option<&(VerifiedDpop, i64)>,
    now_sec: i64,
) -> Result<ActorExchangeContext, FedError> {
    let actor_claims: GrdrAccessClaims = rt
        .key_ring
        .verify_jwt(actor_jwt, Some("at+jwt"))
        .map_err(|e| api_unauthorized(&format!("invalid actor_token: {e}")))?;
    actor_claims
        .validate_binding_claims()
        .map_err(|e| api_denied(&format!("invalid actor_token: {e}")))?;
    if actor_claims.iss != expected_issuer
        || actor_claims.aud != expected_issuer
        || actor_claims.iat > now_sec.saturating_add(rt.limits.max_skew_secs)
        || actor_claims.exp <= now_sec
        || actor_claims.exp.saturating_sub(actor_claims.iat) > MAX_ACCESS_TOKEN_TTL_SECS
    {
        return Err(api_denied("actor_token revoked, expired, or untrusted"));
    }
    let actor_spiffe = SpiffeId::parse(&actor_claims.spiffe_id)
        .map_err(|_| api_denied("actor SPIFFE domain has no active tenant"))?;
    let spiffe_domain = actor_spiffe.trust_domain().to_owned();
    if resolve_tenant_for_spiffe(rt, &actor_claims.spiffe_id).as_deref() != Some(tenant_id) {
        return Err(api_denied("actor SPIFFE domain mismatches subject tenant"));
    }
    let tenant = rt
        .tenant(tenant_id)
        .ok_or_else(|| api_denied("tenant not initialized"))?;
    if !tenant.trusted_spiffe_domains.contains(&spiffe_domain) {
        return Err(api_denied("actor SPIFFE trust domain not trusted"));
    }
    let actor_inst = tenant
        .instances
        .get(&actor_claims.agi_id)
        .ok_or_else(|| api_denied("actor agent instance not registered"))?;
    if actor_inst.lifecycle != AgentLifecycle::Active
        || actor_inst.spiffe_id.as_str() != actor_claims.spiffe_id
    {
        return Err(api_denied("actor agent instance lifecycle is not Active"));
    }
    let actor_sponsor = actor_inst
        .sponsor
        .as_ref()
        .filter(|sp| sp.state == SponsorState::Active)
        .ok_or_else(|| api_denied("actor agent instance lacks active sponsor"))?;
    let actor_lease = tenant
        .leases
        .iter()
        .rev()
        .find(|lease| {
            !lease.revoked
                && lease.expires_at > now_sec
                && lease.jti == actor_claims.jti
                && lease.instance_agi_id == actor_claims.agi_id
                && lease.session_id == actor_claims.session_id
                && lease.device_id == actor_claims.device_id
        })
        .cloned()
        .ok_or_else(|| api_denied("actor_token revoked, expired, or untrusted"))?;
    if actor_claims.cnf.as_ref().is_some_and(|cnf| {
        !verified_dpop
            .is_some_and(|(proof, _)| constant_time_eq(proof.jkt.as_bytes(), cnf.jkt.as_bytes()))
    }) {
        return Err(api_unauthorized(
            "DPoP proof matching actor cnf.jkt is required",
        ));
    }
    Ok(ActorExchangeContext {
        claims: actor_claims,
        lease: actor_lease,
        sponsor_id: actor_sponsor.sponsor_id.clone(),
        spiffe_domain,
    })
}
