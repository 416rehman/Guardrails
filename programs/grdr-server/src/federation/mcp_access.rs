// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Validation of federation-issued access tokens presented to a protected resource such as
//! `/mcp`: signature, issuer, expiry, audience (RFC 8707), revocation and lease.

use grdr_identity::jwt_keys::MAX_ACCESS_TOKEN_TTL_SECS;
use grdr_identity::token_exchange::GrdrAccessClaims;
use jiff::Timestamp;

use super::id_jag::resolve_tenant_for_spiffe;
use super::ledger_revocation::AccessTokenCheck;
use super::types::FederationState;

pub const ACCESS_TOKEN_TYP: &str = "at+jwt";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedResourceToken {
    pub tenant_id: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub jti: String,
    /// The principal the agent acts for; its roles bound what the token's scopes may reach.
    pub sponsor_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceTokenError {
    Unavailable,
    Invalid,
    Expired,
    WrongAudience,
    Revoked,
    SenderConstrained,
}

impl ResourceTokenError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "Authorization server state is unavailable.",
            Self::Invalid => "Bearer token failed verification.",
            Self::Expired => "Bearer token has expired.",
            Self::WrongAudience => {
                "Token audience does not match this protected resource (RFC 8707)."
            }
            Self::Revoked => "Bearer token has been revoked.",
            Self::SenderConstrained => {
                "DPoP-bound tokens are not accepted on this resource; request a bearer token."
            }
        }
    }
}

impl FederationState {
    /// The authorization server (issuer) that protected resources advertise.
    pub async fn issuer_url(&self) -> String {
        self.runtime.read().await.issuer_url.clone()
    }

    /// Verifies `token` for a resource whose identifiers are `resources`. The audience
    /// is read from the signed token itself, never from request headers or parameters.
    pub async fn verify_resource_token(
        &self,
        token: &str,
        resources: &[String],
    ) -> Result<VerifiedResourceToken, ResourceTokenError> {
        self.ensure_healthy()
            .map_err(|_| ResourceTokenError::Unavailable)?;
        let (claims, matched_lease, resolved_tenant, live_sponsor, now) = {
            let rt = self.runtime.read().await;
            let claims: GrdrAccessClaims = rt
                .key_ring
                .verify_jwt(token, Some(ACCESS_TOKEN_TYP))
                .map_err(|_| ResourceTokenError::Invalid)?;
            if claims.validate_binding_claims().is_err() || claims.iss != rt.issuer_url {
                return Err(ResourceTokenError::Invalid);
            }
            let now = Timestamp::now().as_second();
            if claims.exp <= now {
                return Err(ResourceTokenError::Expired);
            }
            if claims.iat > now.saturating_add(rt.limits.max_skew_secs)
                || claims.exp.saturating_sub(claims.iat) > MAX_ACCESS_TOKEN_TTL_SECS
            {
                return Err(ResourceTokenError::Invalid);
            }
            if !resources.contains(&claims.aud) {
                return Err(ResourceTokenError::WrongAudience);
            }
            if claims.cnf.is_some() {
                return Err(ResourceTokenError::SenderConstrained);
            }
            let matched_lease = rt
                .tenants
                .values()
                .flat_map(|t| t.leases.iter())
                .find(|l| l.jti == claims.jti)
                .cloned();
            let resolved_tenant = matched_lease
                .as_ref()
                .map(|l| l.tenant_id.clone())
                .or_else(|| resolve_tenant_for_spiffe(&rt, &claims.spiffe_id));
            let live_sponsor = resolved_tenant
                .as_deref()
                .and_then(|tid| rt.tenant(tid))
                .and_then(|t| t.instances.get(&claims.agi_id))
                .and_then(|inst| inst.sponsor.as_ref())
                .map(|sp| sp.sponsor_id.clone());
            (claims, matched_lease, resolved_tenant, live_sponsor, now)
        };
        let check =
            AccessTokenCheck::of_claims(&claims, matched_lease.as_ref(), live_sponsor.as_deref());
        if let Some(ref tenant_id) = resolved_tenant
            && self
                .ledger
                .is_access_token_revoked(tenant_id, &check, now)
                .await
                .map_err(|_| ResourceTokenError::Unavailable)?
        {
            return Err(ResourceTokenError::Revoked);
        }
        let lease = matched_lease.ok_or(ResourceTokenError::Invalid)?;
        if lease.revoked || lease.expires_at <= now {
            return Err(ResourceTokenError::Revoked);
        }
        Ok(VerifiedResourceToken {
            tenant_id: lease.tenant_id.clone(),
            subject: claims.sub,
            scopes: claims.scope.split_whitespace().map(str::to_owned).collect(),
            jti: claims.jti,
            sponsor_id: lease.sponsor_id.clone(),
        })
    }
}

/// The sponsor of test tokens, bound to every built-in Console role so a test's scopes alone
/// decide what its agent reaches.
#[cfg(test)]
pub(crate) const TEST_SPONSOR: &str = "sponsor_test";

#[cfg(test)]
impl FederationState {
    /// Issues an access token and its lease the way the token endpoint does, for tests of
    /// protected resources.
    pub(crate) async fn mint_test_token(
        &self,
        tenant_id: &str,
        subject: &str,
        scope: &str,
        audience: &str,
        ttl_secs: i64,
    ) -> String {
        let token = self
            .mint_test_token_for_sponsor(
                tenant_id,
                subject,
                TEST_SPONSOR,
                scope,
                audience,
                ttl_secs,
            )
            .await;
        self.app.role_bindings.rebind(
            tenant_id,
            TEST_SPONSOR,
            crate::access::Binding {
                kind: crate::auth::PrincipalKind::Person,
                roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
            },
        );
        token
    }

    /// Issues an access token and lease for an existing sponsor without mutating `role_bindings`.
    pub(crate) async fn mint_test_token_for_sponsor(
        &self,
        tenant_id: &str,
        subject: &str,
        sponsor_id: &str,
        scope: &str,
        audience: &str,
        ttl_secs: i64,
    ) -> String {
        use super::runtime::tenant_trust_domain;
        use super::types::ActiveServerLease;
        let mut rt = self.runtime.write().await;
        let now = Timestamp::now().as_second();
        let jti = format!("jti_{}", uuid::Uuid::now_v7().simple());
        let claims = GrdrAccessClaims {
            iss: rt.issuer_url.clone(),
            sub: subject.to_owned(),
            aud: audience.to_owned(),
            iat: now,
            exp: now.saturating_add(ttl_secs),
            jti: jti.clone(),
            client_id: "test-client".into(),
            scope: scope.to_owned(),
            agi_id: "agi_test".into(),
            spiffe_id: format!("spiffe://{}/agent", tenant_trust_domain(tenant_id)),
            session_id: "ses_test".into(),
            device_id: Some("dev_test".into()),
            sponsor_id: sponsor_id.to_owned(),
            act: None,
            cnf: None,
        };
        let token = rt
            .key_ring
            .sign_jwt(ACCESS_TOKEN_TYP, &claims)
            .expect("test token signs");
        rt.tenant_mut(tenant_id).leases.push(ActiveServerLease {
            lease_id: format!("lease_{jti}"),
            jti,
            tenant_id: tenant_id.to_owned(),
            status_index: 0,
            session_id: "ses_test".into(),
            instance_agi_id: "agi_test".into(),
            device_id: Some("dev_test".into()),
            sponsor_id: sponsor_id.to_owned(),
            expires_at: now.saturating_add(ttl_secs.max(0)),
            revoked: false,
        });
        self.app
            .bind_session_sponsor(tenant_id, "ses_test", sponsor_id);
        token
    }
}
