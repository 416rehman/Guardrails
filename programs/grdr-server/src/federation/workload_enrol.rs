// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `EnrolWorkloadOidc`: a CI job, cluster workload or cloud service account joins with the
//! identity token it already holds. No console credential is involved: the organisation is the one
//! whose trust domain the workload names, the issuer must be one that organisation registered, and
//! a rule the organisation wrote must match the verified claims.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::HeaderMap;
use grdr_identity::attest::{FederatedWorkloadClaim, verify_federated_workload_claim};
use grdr_identity::jwt_keys::MAX_FEDERATION_TOKEN_TTL_SECS;
use jiff::Timestamp;
use serde::Deserialize;

use super::attestation::{verify_device_pop, workload_pop_binding};
use super::enrol::EnrolmentDecisionResponse;
use super::enrol_claims::WorkloadOidcClaims;
use super::enrol_commit::{
    RuleJoinRequest, audit_text, commit_rule_join, refuse_join, validate_join_fields,
};
use super::enrol_gate::{
    RATE_BUCKET_WORKLOAD_OIDC, admit_peer, attestation_refused, no_rule_matched,
};
use super::enrol_rules::matching_oidc_rule;
use super::runtime::{api_denied, tenant_for_trust_domain, tenant_trust_domain};
use super::trust_anchors::WorkloadTrustAnchor;
use super::types::{
    EnrolmentOrigin, FedError, FederationRuntime, FederationState, KeyProtectionGrade,
    public_fleet_key_error,
};

const AUDIT_ADMITTED: &str = "connect.enrol.workload_oidc.admitted";
const AUDIT_REFUSED: &str = "connect.enrol.workload_oidc.refused";
const UNREGISTERED_ISSUER: &str = "this organisation does not accept workloads from that issuer";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadOidcEnrolRequest {
    pub id_token_jwt: String,
    pub claim: FederatedWorkloadClaim,
    pub device_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub public_key_b64: String,
    #[serde(default)]
    pub device_pop_signature_b64: Option<String>,
}

/// What the request names that the organisation's registration answers for.
struct OrganisationTrust {
    tenant_id: String,
    anchor: WorkloadTrustAnchor,
    jwks_ttl: Duration,
}

pub async fn enrol_workload_oidc(
    State(st): State<FederationState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<WorkloadOidcEnrolRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    admit_peer(
        &st,
        RATE_BUCKET_WORKLOAD_OIDC,
        &headers,
        peer.as_ref().map(|Extension(info)| info),
    )
    .await?;
    validate_join_fields(
        &st,
        &req.device_id,
        &req.hostname,
        &req.boot_id,
        &req.public_key_b64,
    )?;
    if req.id_token_jwt.trim().is_empty() {
        return Err(api_denied("OIDC JWT is required"));
    }
    let pop_binding = workload_pop_binding(
        &req.id_token_jwt,
        &req.claim.trust_domain,
        &req.public_key_b64,
    );
    verify_device_pop(
        &req.public_key_b64,
        &pop_binding,
        req.device_pop_signature_b64.as_deref(),
    )
    .map_err(|error| attestation_refused(error.reason()))?;
    let trust = organisation_trust(&st, &req.claim).await?;
    let keys = trust.anchor.keys(&req.claim.issuer, trust.jwks_ttl).await?;
    let oidc_claims: WorkloadOidcClaims = keys
        .verify_oidc_token(req.id_token_jwt.trim())
        .map_err(|_| api_denied("OIDC JWT verification failed"))?;

    let now = Timestamp::now();
    let actor = format!("workload:{}", audit_text(&oidc_claims.sub));
    let verified = {
        let rt = st.runtime.read().await;
        verify_token_claims(&rt, &trust.tenant_id, &oidc_claims, &req.claim, now).and_then(
            |spiffe| {
                let view = oidc_claims
                    .claim_view(req.claim.source)
                    .map_err(api_denied)?;
                if !view.binds(req.claim.source, &req.claim) {
                    return Err(api_denied(
                        "the token's subject does not match the asserted workload_ref and cluster_or_repo",
                    ));
                }
                let rule = rt
                    .tenant(&trust.tenant_id)
                    .and_then(|tenant| {
                        matching_oidc_rule(tenant, req.claim.source, &oidc_claims.iss, &view)
                    })
                    .cloned();
                Ok((spiffe, rule))
            },
        )
    };
    let (spiffe, rule) = match verified {
        Ok(found) => found,
        Err(refusal) => {
            return Err(refuse_join(
                &st,
                &trust.tenant_id,
                AUDIT_REFUSED,
                &actor,
                &req.device_id,
                format!(
                    "Refused workload enrolment for `{}`",
                    audit_text(&req.device_id)
                ),
                refusal,
            )
            .await);
        }
    };
    st.app
        .fleet_signer()
        .map_err(|_| public_fleet_key_error())?;
    let Some(rule) = rule else {
        return Err(refuse_join(
            &st,
            &trust.tenant_id,
            AUDIT_REFUSED,
            &actor,
            &req.device_id,
            format!(
                "Refused workload enrolment for `{}`: no enrolment rule matched the token from `{}`",
                audit_text(&req.device_id),
                audit_text(&oidc_claims.iss)
            ),
            no_rule_matched("no enrolment rule of this organisation matches the workload's token"),
        )
        .await);
    };

    st.ledger
        .consume_workload_oidc(
            &trust.tenant_id,
            &oidc_claims.sub,
            &oidc_claims.iss,
            &oidc_claims.jti,
            oidc_claims.exp,
            now.as_second(),
        )
        .await?;

    let Json(mut decision) = commit_rule_join(
        &st,
        RuleJoinRequest {
            tenant_id: &trust.tenant_id,
            rule: &rule,
            origin: EnrolmentOrigin::WorkloadOidc {
                rule_id: rule.id.clone(),
            },
            device_id: &req.device_id,
            hostname: req.hostname.trim(),
            boot_id: &req.boot_id,
            public_key_b64: &req.public_key_b64,
            key_protection: KeyProtectionGrade::File,
            hardware_key_b64: None,
            hardware_serial_hmac: None,
            hardware_udid_hmac: None,
            identity_summary: &oidc_claims.iss,
            subject: Some(&oidc_claims.sub),
            audit_kind: AUDIT_ADMITTED,
        },
        |rt| ensure_registration_unchanged(rt, &trust.tenant_id, &req.claim.issuer, &trust.anchor),
    )
    .await?;
    decision.workload_spiffe_id = Some(spiffe);
    Ok(Json(decision))
}

/// The organisation whose trust domain the workload names, and the anchor it registered for the
/// issuer. An unknown organisation and an unregistered issuer are answered alike.
async fn organisation_trust(
    st: &FederationState,
    claim: &FederatedWorkloadClaim,
) -> Result<OrganisationTrust, FedError> {
    let rt = st.runtime.read().await;
    let tenant_id = tenant_for_trust_domain(&rt, &claim.trust_domain)
        .ok_or_else(|| api_denied(UNREGISTERED_ISSUER))?;
    let anchor = rt
        .tenant(tenant_id)
        .and_then(|tenant| tenant.workload_trust_anchors.get(&claim.issuer))
        .cloned()
        .ok_or_else(|| api_denied(UNREGISTERED_ISSUER))?;
    Ok(OrganisationTrust {
        tenant_id: tenant_id.to_owned(),
        anchor,
        jwks_ttl: Duration::from_secs(u64::from(rt.limits.federation.jwks_cache_secs)),
    })
}

/// Checks the verified token against the request's claim, the server audience and the allowed
/// clock skew, and returns the workload's SPIFFE id.
fn verify_token_claims(
    rt: &FederationRuntime,
    tenant_id: &str,
    token: &WorkloadOidcClaims,
    claim: &FederatedWorkloadClaim,
    now: Timestamp,
) -> Result<String, FedError> {
    let now_sec = now.as_second();
    let max_skew = rt.limits.max_skew_secs;
    if token.iss != claim.issuer
        || token.sub != claim.subject
        || !token.matches_audience(&rt.issuer_url)
        || token
            .nbf
            .is_some_and(|nbf| nbf > now_sec.saturating_add(max_skew))
        || token.exp <= token.iat
        || token.jti.trim().is_empty()
        || token.iat > now_sec.saturating_add(max_skew)
        || token.exp <= now_sec
        || claim.expires_at.as_second() > token.exp
        || token.exp.saturating_sub(token.iat) > MAX_FEDERATION_TOKEN_TTL_SECS
    {
        return Err(api_denied(
            "OIDC JWT claims failed binding or expiry validation",
        ));
    }
    let spiffe = verify_federated_workload_claim(claim, std::slice::from_ref(&token.iss), now)
        .map_err(|e| api_denied(&e.to_string()))?;
    if spiffe.trust_domain() != tenant_trust_domain(tenant_id) {
        return Err(api_denied(
            "workload SPIFFE trust domain does not match the organisation",
        ));
    }
    Ok(spiffe.as_str().to_owned())
}

fn ensure_registration_unchanged(
    rt: &FederationRuntime,
    tenant_id: &str,
    issuer: &str,
    verified_with: &WorkloadTrustAnchor,
) -> Result<(), FedError> {
    if rt
        .tenant(tenant_id)
        .and_then(|tenant| tenant.workload_trust_anchors.get(issuer))
        .is_some_and(|current| current.same_registration(verified_with))
    {
        Ok(())
    } else {
        Err(api_denied("workload issuer registration changed"))
    }
}
