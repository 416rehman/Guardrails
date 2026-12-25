// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 8693 token exchange of a host assertion for a Console session of the host's user. The
//! caller holds no credential of ours: the host's signature, checked against the organisation's
//! record of that host, is the authentication.

use std::time::Duration;

use axum::Json;
use jiff::Timestamp;

use super::oauth_token::{OAuthTokenRequest, OAuthTokenResponse};
use super::runtime::api_bad_request;
use super::types::{FedError, FederationState};
use crate::access::host_identity::{self, Expectations};

pub(super) async fn exchange_host_assertion(
    st: &FederationState,
    req: &OAuthTokenRequest,
) -> Result<Json<OAuthTokenResponse>, FedError> {
    let token = req
        .subject_token
        .as_deref()
        .ok_or_else(|| api_bad_request("subject_token is required for a host assertion"))?;
    let claimant = host_identity::claimant(token).map_err(FedError)?;
    let kv = &st.app.kv;
    let trust = host_identity::require_trust(kv, &claimant.tenant, &claimant.host_id)
        .map_err(FedError)?
        .value;
    let (audience, skew_secs, key_ttl) = {
        let rt = st.runtime.read().await;
        let key_ttl = Duration::from_secs(u64::from(rt.limits.federation.jwks_cache_secs));
        (rt.issuer_url.clone(), rt.limits.max_skew_secs, key_ttl)
    };
    let keys = st.host_keys.keys(&trust, key_ttl).await?;
    let now: Timestamp = host_identity::clock(kv);
    let claims = host_identity::verify(
        &keys,
        token,
        &trust,
        &Expectations {
            audience: &audience,
            now_secs: now.as_second(),
            skew_secs,
            subject_max_chars: st.app.limits.server.federation.host_subject_max_chars,
        },
    )
    .map_err(FedError)?;
    let accepted = host_identity::accept(&st.app, &trust, &claims, skew_secs)
        .await
        .map_err(FedError)?;
    Ok(Json(OAuthTokenResponse {
        access_token: accepted.token.to_string(),
        token_type: "Bearer".to_owned(),
        expires_in: accepted.expires_in_secs,
        jti: claims.jti,
        scope: String::new(),
        sub: accepted.principal,
        cnf_jkt: None,
    }))
}
