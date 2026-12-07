// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use grdr_crypto::{SigningKeypair, constant_time_eq, sha256_digest, verify_ed25519_raw};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::IdentityError;
use crate::broker_types::Ceiling;
use crate::ceiling_ref::reference_prefix_allows;
use crate::jwt_keys::{
    JwtHeaderFields, MAX_ACCESS_TOKEN_TTL_SECS, MAX_ACT_CHAIN_DEPTH, MAX_FEDERATION_TOKEN_TTL_SECS,
    keypair_to_jwk, sign_jwt_with_key, split_jwt_raw,
};
use crate::spiffe::SpiffeId;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorClaim {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopCnfClaim {
    pub jkt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrdrAccessClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub client_id: String,
    pub scope: String,
    pub agi_id: String,
    pub spiffe_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub sponsor_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<DpopCnfClaim>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrdrFederationClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub trust_domain: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorProfileClaims {
    pub sub: String,
    pub actor_type: String,
    pub act: ActorClaim,
    pub trust_domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopPayload {
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub ath: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TokenExchangeRequest {
    pub subject_claims: GrdrAccessClaims,
    pub requested_audience: String,
    pub requested_scope: String,
    pub actor_subject: String,
    pub parent_ceiling: Ceiling,
    pub child_ceiling: Ceiling,
    pub requested_ttl_secs: i64,
    pub federated_trust_domain: Option<String>,
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpop {
    pub jti: String,
    pub jkt: String,
}

#[derive(Debug, Clone)]
pub struct TokenExchangeService {
    pub issuer: String,
    pub trusted_spiffe_domains: BTreeSet<String>,
}

impl ActorClaim {
    #[must_use]
    pub fn depth(&self) -> u32 {
        let mut count: u32 = 1;
        let mut cursor = self.act.as_deref();
        while let Some(inner) = cursor {
            count = count.saturating_add(1);
            cursor = inner.act.as_deref();
        }
        count
    }
}

impl GrdrAccessClaims {
    pub fn validate_binding_claims(&self) -> Result<(), IdentityError> {
        validate_claim_id(&self.jti, "jti")?;
        validate_claim_id(&self.agi_id, "agi_id")?;
        validate_claim_id(&self.session_id, "session_id")?;
        validate_claim_id(&self.sponsor_id, "sponsor_id")?;
        if let Some(dev_id) = self.device_id.as_deref() {
            validate_claim_id(dev_id, "device_id")?;
        }
        Ok(())
    }
}

pub fn sign_dpop_proof(
    client_kp: &SigningKeypair,
    payload: &DpopPayload,
) -> Result<String, IdentityError> {
    let header = JwtHeaderFields {
        alg: "EdDSA".to_string(),
        typ: "dpop+jwt".to_string(),
        kid: None,
        jwk: Some(keypair_to_jwk(client_kp)),
    };
    sign_jwt_with_key(client_kp, &header, payload)
}

impl TokenExchangeService {
    pub fn exchange_stateless(
        &self,
        req: &TokenExchangeRequest,
        subject_revoked: bool,
        now: Timestamp,
    ) -> Result<(GrdrAccessClaims, Ceiling), IdentityError> {
        let now_sec = now.as_second();
        req.subject_claims.validate_binding_claims()?;
        if req.subject_claims.iss != self.issuer {
            return Err(IdentityError::IssuerError(
                "subject token issuer does not match local authorization server".to_string(),
            ));
        }
        if subject_revoked {
            return Err(IdentityError::IssuerError(
                "subject token jti is revoked".to_string(),
            ));
        }
        if req.subject_claims.iat > now_sec.saturating_add(60) {
            return Err(IdentityError::IssuerError(
                "subject token issued in the future".to_string(),
            ));
        }
        if req.subject_claims.exp <= now_sec {
            return Err(IdentityError::IssuerError(
                "subject token expired".to_string(),
            ));
        }
        if req
            .subject_claims
            .exp
            .saturating_sub(req.subject_claims.iat)
            > MAX_ACCESS_TOKEN_TTL_SECS
        {
            return Err(IdentityError::ScopeExceedsCeiling(
                "subject token TTL exceeds 900s maximum".to_string(),
            ));
        }
        if let Some(ref cnf) = req.subject_claims.cnf {
            let matches_bound = req
                .dpop_jkt
                .as_deref()
                .is_some_and(|jkt| constant_time_eq(jkt.as_bytes(), cnf.jkt.as_bytes()));
            if !matches_bound {
                return Err(IdentityError::IssuerError(
                    "DPoP proof matching cnf.jkt is required for token exchange".to_string(),
                ));
            }
        }
        let subj_spiffe = SpiffeId::parse(&req.subject_claims.spiffe_id)?;
        if !self
            .trusted_spiffe_domains
            .contains(subj_spiffe.trust_domain())
        {
            return Err(IdentityError::InvalidSpiffeId(format!(
                "untrusted subject SPIFFE domain `{}`",
                subj_spiffe.trust_domain()
            )));
        }
        let actor_spiffe = SpiffeId::parse(&req.actor_subject)?;
        if !self
            .trusted_spiffe_domains
            .contains(actor_spiffe.trust_domain())
        {
            return Err(IdentityError::InvalidSpiffeId(format!(
                "untrusted actor SPIFFE domain `{}`",
                actor_spiffe.trust_domain()
            )));
        }
        if let Some(domain) = req.federated_trust_domain.as_deref()
            && !self.trusted_spiffe_domains.contains(domain)
        {
            return Err(IdentityError::InvalidSpiffeId(format!(
                "untrusted federated SPIFFE domain `{domain}`"
            )));
        }

        let delegated = ActorClaim {
            sub: req.actor_subject.clone(),
            act: req.subject_claims.act.clone().map(Box::new),
        };
        if delegated.depth() > MAX_ACT_CHAIN_DEPTH {
            return Err(IdentityError::ScopeExceedsCeiling(
                "nested act chain exceeds max depth 4".to_string(),
            ));
        }

        let effective_ceiling = req.parent_ceiling.intersect(&req.child_ceiling);
        if effective_ceiling.allowed_classes.is_empty()
            || effective_ceiling.allowed_accounts.is_empty()
            || effective_ceiling.allowed_actions.is_empty()
            || effective_ceiling.allowed_resource_prefixes.is_empty()
        {
            return Err(IdentityError::ScopeExceedsCeiling(
                "effective ceiling intersection is empty".to_string(),
            ));
        }
        if !effective_ceiling
            .allowed_resource_prefixes
            .iter()
            .any(|prefix| reference_prefix_allows(prefix, &req.requested_audience))
        {
            return Err(IdentityError::ScopeExceedsCeiling(
                "requested audience exceeds effective ceiling resource prefixes".to_string(),
            ));
        }

        let ttl = req
            .requested_ttl_secs
            .min(effective_ceiling.max_ttl_secs)
            .min(MAX_ACCESS_TOKEN_TTL_SECS)
            .min(req.subject_claims.exp.saturating_sub(now_sec));
        if ttl <= 0 {
            return Err(IdentityError::ScopeExceedsCeiling(
                "exchanged token effective TTL must be positive".to_string(),
            ));
        }

        let intersected_scopes: Vec<&str> = req
            .requested_scope
            .split_whitespace()
            .filter(|wanted| {
                req.subject_claims
                    .scope
                    .split_whitespace()
                    .any(|granted| granted == *wanted)
            })
            .collect();
        if intersected_scopes.is_empty() {
            return Err(IdentityError::ScopeExceedsCeiling(
                "token exchange requested scopes not held by subject".to_string(),
            ));
        }

        let bound_jkt = req
            .subject_claims
            .cnf
            .as_ref()
            .map(|c| c.jkt.clone())
            .or_else(|| req.dpop_jkt.clone());
        let claims = GrdrAccessClaims {
            iss: self.issuer.clone(),
            sub: req.subject_claims.sub.clone(),
            aud: req.requested_audience.clone(),
            iat: now_sec,
            exp: now_sec.saturating_add(ttl),
            jti: format!("jti_{}", Uuid::now_v7().simple()),
            client_id: req.subject_claims.client_id.clone(),
            scope: intersected_scopes.join(" "),
            agi_id: req.subject_claims.agi_id.clone(),
            spiffe_id: req.subject_claims.spiffe_id.clone(),
            session_id: req.subject_claims.session_id.clone(),
            device_id: req.subject_claims.device_id.clone(),
            sponsor_id: req.subject_claims.sponsor_id.clone(),
            act: Some(delegated),
            cnf: bound_jkt.map(|jkt| DpopCnfClaim { jkt }),
        };
        Ok((claims, effective_ceiling))
    }
}

/// Validate a DPoP proof signature, `htm`/`htu`/`iat`/`ath` claims without mutating a cache.
pub fn verify_dpop_proof_stateless(
    dpop_jwt: &str,
    expected_method: &str,
    expected_url: &str,
    presented_access_token: Option<&str>,
    now: Timestamp,
) -> Result<(VerifiedDpop, i64), IdentityError> {
    let (header, p_raw, signing_input, sig_arr) = split_jwt_raw(dpop_jwt)?;
    if header.typ != "dpop+jwt" || header.alg != "EdDSA" {
        return Err(IdentityError::IssuerError(
            "DPoP proof must use typ=dpop+jwt and alg=EdDSA".to_string(),
        ));
    }
    let jwk = header
        .jwk
        .as_ref()
        .ok_or_else(|| IdentityError::IssuerError("DPoP header missing jwk".to_string()))?;
    let pk_arr = jwk.public_key_bytes()?;
    verify_ed25519_raw(&pk_arr, signing_input.as_bytes(), &sig_arr).map_err(|_| {
        IdentityError::IssuerError("DPoP proof signature verification failed".to_string())
    })?;
    let payload: DpopPayload = serde_json::from_slice(&p_raw)
        .map_err(|e| IdentityError::IssuerError(format!("parse DPoP payload: {e}")))?;

    if !payload.htm.eq_ignore_ascii_case(expected_method) || payload.htu != expected_url {
        return Err(IdentityError::IssuerError(
            "DPoP proof htm/htu does not match request".to_string(),
        ));
    }
    let now_sec = now.as_second();
    if payload.iat > now_sec.saturating_add(60)
        || now_sec.saturating_sub(payload.iat) > MAX_FEDERATION_TOKEN_TTL_SECS
    {
        return Err(IdentityError::IssuerError(
            "DPoP proof iat outside accepted window".to_string(),
        ));
    }
    if let Some(tok) = presented_access_token {
        let expected_ath = B64_URL.encode(sha256_digest(tok.as_bytes()));
        if !payload
            .ath
            .as_deref()
            .is_some_and(|ath| constant_time_eq(ath.as_bytes(), expected_ath.as_bytes()))
        {
            return Err(IdentityError::IssuerError(
                "DPoP ath claim does not match presented access token".to_string(),
            ));
        }
    }
    if payload.jti.is_empty()
        || payload.jti.trim() != payload.jti
        || payload.jti.chars().any(char::is_control)
    {
        return Err(IdentityError::IssuerError(
            "DPoP proof jti must be trimmed, non-empty, and free of control characters".to_string(),
        ));
    }
    let jkt = jwk.thumbprint_sha256_b64()?;
    Ok((
        VerifiedDpop {
            jti: payload.jti,
            jkt,
        },
        payload.iat,
    ))
}

pub fn normalize_actor_profile(claims: &GrdrAccessClaims) -> ActorProfileClaims {
    let act = claims.act.clone().unwrap_or(ActorClaim {
        sub: claims.spiffe_id.clone(),
        act: None,
    });
    let domain = claims
        .spiffe_id
        .strip_prefix("spiffe://")
        .and_then(|s| s.split('/').next())
        .unwrap_or("local")
        .to_string();
    ActorProfileClaims {
        sub: claims.sub.clone(),
        actor_type: "agent_instance".to_string(),
        act,
        trust_domain: domain,
    }
}

fn validate_claim_id(val: &str, field: &str) -> Result<(), IdentityError> {
    if val.is_empty() || val.trim() != val || val.chars().any(char::is_control) {
        return Err(IdentityError::IssuerError(format!(
            "access token {field} must be non-empty, trimmed, and free of control characters"
        )));
    }
    Ok(())
}
