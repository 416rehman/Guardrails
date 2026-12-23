// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where an organisation registers, lists and withdraws the host products whose signed-in users
//! it accepts. The roles a host may assert are bounded by what the caller itself may grant.

use axum::Json;
use axum::extract::{Extension, State};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::host_keys::checked_jwks_uri;
use super::runtime::{api_bad_request, console_caller};
use super::types::{FedError, FederationState};
use crate::access::host_identity::{self, HostKeys, HostTrust, TrustDraft};
use crate::auth::AuthContext;
use crate::store::kv::Versioned;

use grdr_identity::jwt_keys::ExternalJwkSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterHostTrustRequest {
    host_id: String,
    jwks: Option<Value>,
    jwks_uri: Option<String>,
    allowed_roles: Vec<String>,
    max_assertion_secs: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawHostTrustRequest {
    host_id: String,
}

#[derive(Debug, Serialize)]
pub struct HostTrustView {
    host_id: String,
    key_source: &'static str,
    key_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
    allowed_roles: Vec<String>,
    max_assertion_secs: u32,
    registered_by: String,
    registered_at: Timestamp,
    version: u64,
}

#[derive(Debug, Serialize)]
pub struct ListHostTrustsResponse {
    host_trusts: Vec<HostTrustView>,
}

impl From<Versioned<HostTrust>> for HostTrustView {
    fn from(record: Versioned<HostTrust>) -> Self {
        let trust = record.value;
        let (key_source, key_ids, jwks_uri) = match trust.keys {
            HostKeys::Imported(keys) => ("imported", keys.key_ids(), None),
            HostKeys::Url(url) => ("url", Vec::new(), Some(url)),
        };
        Self {
            host_id: trust.host_id,
            key_source,
            key_ids,
            jwks_uri,
            allowed_roles: trust.allowed_roles,
            max_assertion_secs: trust.max_assertion_secs,
            registered_by: trust.registered_by,
            registered_at: trust.registered_at,
            version: record.version,
        }
    }
}

pub async fn register_host_trust(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<RegisterHostTrustRequest>,
) -> Result<Json<HostTrustView>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    let keys = match (req.jwks, req.jwks_uri) {
        (Some(jwks), None) => HostKeys::Imported(
            ExternalJwkSet::from_public_json(&jwks)
                .map_err(|error| api_bad_request(&error.to_string()))?,
        ),
        (None, Some(uri)) => HostKeys::Url(checked_jwks_uri(&uri)?),
        _ => return Err(api_bad_request("provide either jwks or jwks_uri")),
    };
    let registered = host_identity::register(
        &st.app,
        ctx,
        TrustDraft {
            host_id: req.host_id,
            keys,
            allowed_roles: req.allowed_roles,
            max_assertion_secs: req.max_assertion_secs,
        },
    )
    .await
    .map_err(FedError)?;
    Ok(Json(registered.into()))
}

pub async fn list_host_trusts(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<ListHostTrustsResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    let host_trusts = host_identity::list(&st.app.kv, &ctx.tenant_id)
        .map_err(FedError)?
        .into_iter()
        .map(HostTrustView::from)
        .collect();
    Ok(Json(ListHostTrustsResponse { host_trusts }))
}

pub async fn withdraw_host_trust(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<WithdrawHostTrustRequest>,
) -> Result<Json<serde_json::Value>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    host_identity::withdraw(&st.app, ctx, &req.host_id)
        .await
        .map_err(FedError)?;
    Ok(Json(serde_json::json!({})))
}
