// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use grdr_crypto::constant_time_eq;
use grdr_identity::attest::SponsorState;
use grdr_identity::jwt_keys::MAX_ACCESS_TOKEN_TTL_SECS;
use grdr_identity::spiffe::{AgentLifecycle, SpiffeId};
use grdr_identity::standards_adapters::TransactionTokenClaims;
use grdr_identity::token_exchange::{GrdrAccessClaims, verify_dpop_proof_stateless};
use grdr_schema::access::Realm;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::access::RoleBindings;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::AppState;

use super::issuance::{IssuanceCheck, ensure_still_issuable};
use super::ledger_revocation::AccessTokenCheck;
use super::runtime::{
    api_bad_request, api_denied, api_unauthorized, console_caller, tenant_trust_domain,
};
use super::types::{FedError, FederationState, TenantFederationState};

const EVALUATE_ANY: &str = crate::access::perm::ACCESS_EVALUATE_ANY;

#[derive(Debug, Deserialize)]
pub struct TransactionTokenRequest {
    pub subject_token: String,
    pub audience: String,
    pub purpose: String,
    pub tctx: serde_json::Value,
    pub rctx: serde_json::Value,
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct TransactionTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub txn: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthZenSubject {
    #[serde(rename = "type")]
    pub subject_type: String,
    pub id: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthZenAction {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthZenResource {
    #[serde(rename = "type")]
    pub resource_type: String,
    pub id: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthZenEvaluationRequest {
    pub subject: AuthZenSubject,
    pub action: AuthZenAction,
    pub resource: AuthZenResource,
    #[serde(default)]
    pub context: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct AuthZenEvaluationResponse {
    pub decision: bool,
    pub context: serde_json::Value,
}

pub async fn post_transaction_token(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    headers: HeaderMap,
    Json(req): Json<TransactionTokenRequest>,
) -> Result<Json<TransactionTokenResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    let now = Timestamp::now();
    let now_sec = now.as_second();
    let dpop_hdr = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let (
        subject,
        subject_lease,
        subject_sponsor,
        subject_domain,
        expected_issuer,
        verified_dpop,
        effective_ttl,
        txn,
        claims,
    ) = {
        let rt = st.runtime.read().await;
        let expected_issuer = rt.issuer_url.clone();
        let subject: GrdrAccessClaims = rt
            .key_ring
            .verify_jwt(&req.subject_token, Some("at+jwt"))
            .map_err(|e| api_unauthorized(&e.to_string()))?;
        subject
            .validate_binding_claims()
            .map_err(|e| api_denied(&e.to_string()))?;
        let subj_spiffe =
            SpiffeId::parse(&subject.spiffe_id).map_err(|e| api_denied(&e.to_string()))?;
        let subject_domain = subj_spiffe.trust_domain().to_owned();
        if subject_domain != tenant_trust_domain(&ctx.tenant_id)
            || !rt
                .tenant(&ctx.tenant_id)
                .is_some_and(|t| t.trusted_spiffe_domains.contains(&subject_domain))
        {
            return Err(api_denied("subject token trust domain mismatches tenant"));
        }
        if subject.iss != expected_issuer
            || subject.iat > now_sec.saturating_add(rt.limits.max_skew_secs)
            || subject.exp <= now_sec
            || subject.exp.saturating_sub(subject.iat) > MAX_ACCESS_TOKEN_TTL_SECS
        {
            return Err(api_denied("subject token revoked, expired, or untrusted"));
        }
        let subject_sponsor = rt
            .tenant(&ctx.tenant_id)
            .and_then(|t| t.instances.get(&subject.agi_id))
            .filter(|inst| {
                inst.lifecycle == AgentLifecycle::Active
                    && inst.spiffe_id.as_str() == subject.spiffe_id
            })
            .and_then(|inst| inst.sponsor.as_ref())
            .filter(|sp| sp.state == SponsorState::Active)
            .map(|sp| sp.sponsor_id.clone())
            .ok_or_else(|| {
                api_denied("subject agent instance must be Active with an active sponsor")
            })?;

        let verified_dpop = if let Some(ref cnf) = subject.cnf {
            let jwt = dpop_hdr
                .as_deref()
                .ok_or_else(|| api_unauthorized("DPoP proof required for bound subject token"))?;
            let expected_url = format!(
                "{}/oauth2/transaction-token",
                expected_issuer.trim_end_matches('/')
            );
            let (verified, dpop_iat) = verify_dpop_proof_stateless(
                jwt,
                "POST",
                &expected_url,
                Some(&req.subject_token),
                now,
            )
            .map_err(|e| api_unauthorized(&e.to_string()))?;
            if !constant_time_eq(verified.jkt.as_bytes(), cnf.jkt.as_bytes()) {
                return Err(api_unauthorized(
                    "DPoP JWK thumbprint mismatches subject cnf.jkt",
                ));
            }
            Some((verified, dpop_iat))
        } else {
            None
        };

        let ttl = req.ttl_secs.unwrap_or(180).clamp(15, 300);
        let exp = now_sec.saturating_add(ttl).min(subject.exp);
        if exp <= now_sec {
            return Err(api_denied("subject token remaining lifetime exhausted"));
        }
        let effective_ttl = exp.saturating_sub(now_sec);
        let txn = format!("txn_{}", Uuid::now_v7().simple());
        let claims = TransactionTokenClaims {
            iss: expected_issuer.clone(),
            sub: subject.sub.clone(),
            aud: req.audience,
            txn: txn.clone(),
            purp: req.purpose,
            tctx: req.tctx,
            rctx: req.rctx,
            iat: now_sec,
            exp,
        };
        claims
            .validate(now)
            .map_err(|e| api_bad_request(&e.to_string()))?;
        // The lease stays on the replica that issued the token; claims carry session, optional
        // device, and instance sponsor so every replica enforces target revocations.
        let tenant = rt.tenant(&ctx.tenant_id);
        let subject_lease = tenant
            .and_then(|t| t.leases.iter().find(|lease| lease.jti == subject.jti))
            .cloned();
        (
            subject,
            subject_lease,
            subject_sponsor,
            subject_domain,
            expected_issuer,
            verified_dpop,
            effective_ttl,
            txn,
            claims,
        )
    };

    let subject_check =
        AccessTokenCheck::of_claims(&subject, subject_lease.as_ref(), Some(&subject_sponsor));
    if st
        .ledger
        .is_access_token_revoked(&ctx.tenant_id, &subject_check, now_sec)
        .await?
    {
        return Err(api_denied("subject token revoked, expired, or untrusted"));
    }
    let signing_targets = subject_check.binding.targets();
    if st
        .ledger
        .is_targets_revoked(&ctx.tenant_id, &signing_targets, now_sec)
        .await?
    {
        return Err(api_denied(
            "subject instance, session, sponsor, or device target is revoked",
        ));
    }
    if let Some((ref verified, dpop_iat)) = verified_dpop {
        st.ledger
            .consume_dpop(&ctx.tenant_id, &subject.agi_id, verified, dpop_iat, now_sec)
            .await?;
    }
    let rt = st.runtime.read().await;
    let latest_sponsor = rt
        .tenant(&ctx.tenant_id)
        .and_then(|t| t.instances.get(&subject.agi_id))
        .and_then(|inst| inst.sponsor.as_ref())
        .map(|sp| sp.sponsor_id.as_str());
    if rt.issuer_url != expected_issuer
        || !rt
            .tenant(&ctx.tenant_id)
            .is_some_and(|t| t.trusted_spiffe_domains.contains(&subject_domain))
        || latest_sponsor != Some(subject_sponsor.as_str())
    {
        return Err(api_denied(
            "tenant trust domain, issuer, or sponsor changed",
        ));
    }
    ensure_still_issuable(
        &rt,
        &IssuanceCheck {
            tenant_id: &ctx.tenant_id,
            agi_id: &subject.agi_id,
            spiffe_id: Some(&subject.spiffe_id),
            required_leases: &[],
            unrevoked_jtis: &[subject.jti.as_str()],
            now_sec,
        },
    )?;
    let jwt = rt
        .key_ring
        .sign_jwt("txntoken+jwt", &claims)
        .map_err(|e| api_bad_request(&e.to_string()))?;
    Ok(Json(TransactionTokenResponse {
        access_token: jwt,
        token_type: "txn_token".to_string(),
        expires_in: effective_ttl,
        txn,
    }))
}

/// AuthZEN 1.0 evaluation (`POST /access/v1/evaluation`): the Console's Cedar decision for a
/// user or agent subject, from the roles bound to it in the caller's organisation.
pub async fn post_authzen_evaluate(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<AuthZenEvaluationRequest>,
) -> Result<Json<AuthZenEvaluationResponse>, FedError> {
    st.ensure_healthy()?;
    let caller = console_caller(auth.as_deref())?;
    let delegated = crate::access::permits(&st.app, caller, EVALUATE_ANY);
    if !delegated && req.subject.id != caller.principal_id {
        return Err(api_denied(
            "ordinary caller cannot assert another AuthZEN subject.id",
        ));
    }

    let rt = st.runtime.read().await;
    let tenant = rt.tenant(&caller.tenant_id);
    let subjects = Subjects {
        tenant,
        bindings: &st.app.role_bindings,
        caller,
        delegated,
    };
    let decision = evaluate_authzen_decision(&st.app, &subjects, &req).await;
    Ok(Json(AuthZenEvaluationResponse {
        decision,
        context: serde_json::json!({
            "caller_principal": caller.principal_id,
            "tenant_id": caller.tenant_id,
            "gateway_delegated": delegated,
            "resource": req.resource.id,
            "request_context": req.context,
        }),
    }))
}

/// Who a decision may be made for: the caller, and with `access.evaluate.any` any principal
/// bound in its organisation.
pub(crate) struct Subjects<'a> {
    pub tenant: Option<&'a TenantFederationState>,
    pub bindings: &'a RoleBindings,
    pub caller: &'a AuthContext,
    pub delegated: bool,
}

impl Subjects<'_> {
    /// The roles of a user or service subject.
    fn principal(&self, id: &str) -> Option<AuthContext> {
        if id == self.caller.principal_id {
            return Some(self.caller.clone());
        }
        if !self.delegated {
            return None;
        }
        let binding = self.bindings.get(&self.caller.tenant_id, id)?;
        Some(self.context(id, binding.kind, binding.roles))
    }

    /// An agent acts as an agent session with its active sponsor's roles.
    fn agent(&self, id: &str) -> Option<AuthContext> {
        let tenant = self.tenant?;
        let resolved_spiffe = tenant.alias_map.resolve_enrolled_id(id);
        let inst = tenant.instances.values().find(|inst| {
            inst.agi_id == id
                || inst.spiffe_id.as_str() == id
                || resolved_spiffe.is_some_and(|sp| inst.spiffe_id.as_str() == sp)
        })?;
        let sponsor = inst
            .sponsor
            .as_ref()
            .filter(|sp| sp.state == SponsorState::Active)?;
        if inst.lifecycle != AgentLifecycle::Active {
            return None;
        }
        let roles = self.principal(&sponsor.sponsor_id)?.roles;
        Some(self.context(&inst.agi_id, PrincipalKind::AgentSession, roles))
    }

    fn context(&self, id: &str, kind: PrincipalKind, roles: Vec<String>) -> AuthContext {
        AuthContext {
            principal_id: id.to_owned(),
            tenant_id: self.caller.tenant_id.clone(),
            plane: AuthPlane::Console,
            kind,
            roles,
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::None,
        }
    }
}

/// True only when the action is a Console permission, the resource is of the type it governs and
/// exists in the caller's organisation, and Cedar allows the subject to take it. Unknown actions,
/// resources and subjects are refused.
pub(crate) async fn evaluate_authzen_decision(
    app: &AppState,
    subjects: &Subjects<'_>,
    req: &AuthZenEvaluationRequest,
) -> bool {
    let Some(permission) = crate::access::permission(req.action.name.trim()) else {
        return false;
    };
    if permission.realm != Realm::Console
        || permission.resource != req.resource.resource_type
        || req.resource.id.trim().is_empty()
    {
        return false;
    }
    let subject = match req.subject.subject_type.as_str() {
        "agent" => subjects.agent(&req.subject.id),
        "user" => {
            let in_active_session = ["agi_id", "session_spiffe_id"].iter().all(|key| {
                req.context
                    .get(key)
                    .is_none_or(|raw| raw.as_str().is_some_and(|id| subjects.agent(id).is_some()))
            });
            subjects
                .principal(&req.subject.id)
                .filter(|_| in_active_session)
        }
        _ => None,
    };
    let Some(subject) = subject else {
        return false;
    };
    let Some(resource) = super::authzen_resources::resolve(
        app,
        &subjects.caller.tenant_id,
        &req.resource.resource_type,
        &req.resource.id,
    )
    .await
    else {
        return false;
    };
    crate::access::decide(app, &subject, &permission.id, resource.target()).is_ok()
}
