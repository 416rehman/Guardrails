// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, State};
use grdr_identity::attest::{
    BootKeyCertificate, FederatedWorkloadClaim, FederatedWorkloadSource,
    verify_federated_workload_claim,
};
use grdr_identity::jwt_keys::MAX_FEDERATION_TOKEN_TTL_SECS;
use grdr_model::InstallProfile;
use jiff::Timestamp;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::AuthContext;

use super::enrol::EnrolmentDecisionResponse;
use super::runtime::{
    api_bad_request, api_conflict, api_denied, require_console_scope, tenant_trust_domain,
};
use super::trust_anchors::WorkloadTrustAnchor;
use super::types::{
    EnrolledDeviceRecord, EnrolmentMethod, FedError, FederationRuntime, FederationState,
    ServerEnrolmentState,
};

#[derive(Debug, Deserialize)]
pub struct WorkloadOidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: WorkloadAudience,
    pub nbf: Option<i64>,
    pub azp: Option<String>,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub project_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum WorkloadAudience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Debug, Deserialize)]
pub struct WorkloadOidcEnrolRequest {
    pub id_token_jwt: String,
    pub claim: FederatedWorkloadClaim,
    pub device_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub public_key_b64: String,
}

impl WorkloadOidcClaims {
    fn matches_audience(&self, expected: &str) -> bool {
        let audience_matches = match &self.aud {
            WorkloadAudience::Single(aud) => aud == expected,
            WorkloadAudience::Multiple(aud) => {
                aud.iter().any(|item| item == expected)
                    && (aud.len() == 1 || self.azp.as_deref() == Some(expected))
            }
        };
        audience_matches && self.azp.as_deref().is_none_or(|azp| azp == expected)
    }
}

pub async fn enrol_workload_oidc(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<WorkloadOidcEnrolRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = require_console_scope(auth.as_deref(), "identity:write")?;
    grdr_crypto::validate_public_key_b64(&req.public_key_b64)
        .map_err(|e| api_bad_request(&format!("invalid workload key: {e}")))?;
    let (anchor, ttl) = {
        let rt = st.runtime.read().await;
        let anchor = rt
            .tenant(&ctx.tenant_id)
            .and_then(|tenant| tenant.workload_trust_anchors.get(&req.claim.issuer))
            .cloned()
            .ok_or_else(|| api_denied("workload issuer is not registered for this organisation"))?;
        (
            anchor,
            Duration::from_secs(u64::from(rt.limits.federation.jwks_cache_secs)),
        )
    };
    let keys = anchor.keys(&req.claim.issuer, ttl).await?;
    let oidc_claims: WorkloadOidcClaims = keys
        .verify_oidc_token(req.id_token_jwt.trim())
        .map_err(|_| api_denied("OIDC JWT verification failed"))?;

    let (now, now_sec, spiffe) = {
        let mut rt = st.runtime.write().await;
        let now = Timestamp::now();
        let now_sec = now.as_second();
        ensure_registration_unchanged(&rt, &ctx.tenant_id, &req.claim.issuer, &anchor)?;
        let expected_aud = rt.issuer_url.clone();
        let expected_domain = tenant_trust_domain(&ctx.tenant_id);
        let max_skew = rt.limits.max_skew_secs;
        let max_devices = rt.limits.max_devices;
        let tenant = rt.tenant_mut(&ctx.tenant_id);
        if tenant.enrolled_devices.contains_key(&req.device_id) {
            return Err(api_conflict(&format!(
                "device_id `{}` is already enrolled",
                req.device_id
            )));
        }
        if tenant.enrolled_devices.len() >= max_devices {
            return Err(api_denied("tenant enrolled device cap reached"));
        }
        if oidc_claims.iss != req.claim.issuer
            || oidc_claims.sub != req.claim.subject
            || !oidc_claims.matches_audience(&expected_aud)
            || oidc_claims
                .nbf
                .is_some_and(|nbf| nbf > now_sec.saturating_add(max_skew))
            || oidc_claims.exp <= oidc_claims.iat
            || oidc_claims.jti.trim().is_empty()
            || oidc_claims.iat > now_sec.saturating_add(max_skew)
            || oidc_claims.exp <= now_sec
            || req.claim.expires_at.as_second() > oidc_claims.exp
            || oidc_claims.exp.saturating_sub(oidc_claims.iat) > MAX_FEDERATION_TOKEN_TTL_SECS
        {
            return Err(api_denied(
                "OIDC JWT claims failed binding or expiry validation",
            ));
        }
        verify_oidc_workload_subject_binding(&oidc_claims, &req.claim)?;
        let spiffe = verify_federated_workload_claim(
            &req.claim,
            std::slice::from_ref(&oidc_claims.iss),
            now,
        )
        .map_err(|e| api_denied(&e.to_string()))?;
        if spiffe.trust_domain() != expected_domain {
            return Err(api_denied(
                "workload SPIFFE trust domain does not match the organisation",
            ));
        }
        (now, now_sec, spiffe)
    };

    st.ledger
        .consume_workload_oidc(
            &ctx.tenant_id,
            &oidc_claims.sub,
            &oidc_claims.iss,
            &oidc_claims.jti,
            oidc_claims.exp,
            now_sec,
        )
        .await?;

    let cert = BootKeyCertificate {
        device_id: req.device_id.clone(),
        boot_id: req.boot_id,
        key_id: format!("wk_{}", Uuid::now_v7().simple()),
        public_key_b64: req.public_key_b64,
        issued_at: now,
    };
    let dev = EnrolledDeviceRecord {
        device_id: req.device_id.clone(),
        hostname: req.hostname,
        profile: InstallProfile::Protected,
        essentials_floor_locked: true,
        state: ServerEnrolmentState::Admitted,
        method: EnrolmentMethod::WorkloadOidc,
        key_id: Some(cert.key_id.clone()),
        deployment_key_id: None,
        enrolled_at: now,
    };
    let mut rt = st.runtime.write().await;
    // The ledger wait released the lock: the anchor may have been removed or rotated since.
    ensure_registration_unchanged(&rt, &ctx.tenant_id, &req.claim.issuer, &anchor)?;
    let max_devices = rt.limits.max_devices;
    {
        let tenant = rt.tenant_mut(&ctx.tenant_id);
        if tenant.enrolled_devices.contains_key(&dev.device_id) {
            return Err(api_conflict(&format!(
                "device_id `{}` is already enrolled",
                dev.device_id
            )));
        }
        if tenant.enrolled_devices.len() >= max_devices {
            return Err(api_denied("tenant enrolled device cap reached"));
        }
        tenant
            .enrolled_devices
            .insert(dev.device_id.clone(), dev.clone());
    }
    if let Err(err) = st.persist_runtime(&rt) {
        rt.tenant_mut(&ctx.tenant_id)
            .enrolled_devices
            .remove(&dev.device_id);
        return Err(err);
    }
    Ok(Json(EnrolmentDecisionResponse {
        device: dev,
        cert: Some(cert),
        workload_spiffe_id: Some(spiffe.as_str().to_owned()),
    }))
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

fn verify_oidc_workload_subject_binding(
    claims: &WorkloadOidcClaims,
    claim: &FederatedWorkloadClaim,
) -> Result<(), FedError> {
    let wl_ref = claim.workload_ref.trim();
    let cluster_or_repo = claim.cluster_or_repo.trim();
    if wl_ref.is_empty() || cluster_or_repo.is_empty() {
        return Err(api_denied("workload_ref and cluster_or_repo are required"));
    }
    if !claims.sub.split([':', '/']).any(|seg| seg == wl_ref) {
        return Err(api_denied(
            "OIDC sub claim does not match asserted workload_ref",
        ));
    }
    let repo_ok = match claim.source {
        FederatedWorkloadSource::GitHubActionsOidc => {
            claims
                .repository
                .as_deref()
                .or_else(|| claims.sub.strip_prefix("repo:")?.split(':').next())
                == Some(cluster_or_repo)
        }
        FederatedWorkloadSource::GitLabOidc => {
            claims
                .project_path
                .as_deref()
                .or_else(|| claims.sub.strip_prefix("project_path:")?.split(':').next())
                == Some(cluster_or_repo)
        }
        FederatedWorkloadSource::KubernetesOidc
        | FederatedWorkloadSource::SpireFederation
        | FederatedWorkloadSource::AwsIrsa
        | FederatedWorkloadSource::GcpWif => claims
            .sub
            .split([':', '/'])
            .any(|seg| seg == cluster_or_repo),
    };
    if !repo_ok {
        return Err(api_denied(
            "OIDC sub claim does not match asserted cluster_or_repo",
        ));
    }
    Ok(())
}
