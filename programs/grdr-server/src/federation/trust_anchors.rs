// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use grdr_egress::{EgressPolicy, HttpRequest};
use grdr_identity::http_security::validate_exact_endpoint_url;
use grdr_identity::jwt_keys::{ExternalJwkSet, OkpEd25519Jwk};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::auth::AuthContext;

use super::runtime::{api_bad_request, api_denied, api_not_found, require_console_scope};
use super::types::{FedError, FederationRuntime, FederationState, TenantFederationState};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WorkloadTrustAnchor {
    source: WorkloadKeySource,
    #[serde(skip)]
    cache: Arc<Mutex<Option<CachedKeys>>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum WorkloadKeySource {
    Imported(ExternalJwkSet),
    Discovery,
}

#[derive(Debug)]
struct CachedKeys {
    expires: Instant,
    keys: Arc<ExternalJwkSet>,
}

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    jwks_uri: String,
}

#[derive(Debug, Copy, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrustAnchorKind {
    IdpJag,
    SsfTransmitter,
    WorkloadOidc,
    HardwareCa,
}

#[derive(Debug, Deserialize)]
pub struct RegisterTrustAnchorRequest {
    kind: TrustAnchorKind,
    jwk: Option<Value>,
    jwks: Option<Value>,
    issuer_url: Option<String>,
    hardware_vendor: Option<String>,
    tenant_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RegisterTrustAnchorResponse {
    kind: TrustAnchorKind,
    kid: Option<String>,
    tenant_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WorkloadAnchorRequest {
    issuer_url: String,
    tenant_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WorkloadAnchorSummary {
    issuer_url: String,
    source: &'static str,
    key_ids: Vec<String>,
}

impl WorkloadTrustAnchor {
    pub fn same_registration(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cache, &other.cache)
    }

    pub async fn keys(&self, issuer: &str, ttl: Duration) -> Result<Arc<ExternalJwkSet>, FedError> {
        self.keys_using(issuer, ttl, fetch).await
    }

    async fn keys_using(
        &self,
        issuer: &str,
        ttl: Duration,
        fetch_document: impl AsyncFn(&str) -> Result<Vec<u8>, FedError>,
    ) -> Result<Arc<ExternalJwkSet>, FedError> {
        match &self.source {
            WorkloadKeySource::Imported(keys) => Ok(Arc::new(keys.clone())),
            WorkloadKeySource::Discovery => {
                let mut cache = self.cache.lock().await;
                if let Some(entry) = cache
                    .as_ref()
                    .filter(|entry| entry.expires > Instant::now())
                {
                    return Ok(Arc::clone(&entry.keys));
                }
                let discovery_url = format!(
                    "{}/.well-known/openid-configuration",
                    issuer.trim_end_matches('/')
                );
                let discovery: DiscoveryDocument =
                    serde_json::from_slice(&fetch_document(&discovery_url).await?)
                        .map_err(|_| lookup_failed())?;
                if discovery.issuer != issuer {
                    return Err(api_denied(
                        "OIDC discovery issuer does not match registered issuer",
                    ));
                }
                let jwks = serde_json::from_slice(&fetch_document(&discovery.jwks_uri).await?)
                    .map_err(|_| lookup_failed())?;
                let keys = public_jwks(jwks).map_err(|_| lookup_failed())?;
                let keys = Arc::new(keys);
                let expires = Instant::now().checked_add(ttl).ok_or_else(lookup_failed)?;
                *cache = Some(CachedKeys {
                    expires,
                    keys: Arc::clone(&keys),
                });
                Ok(keys)
            }
        }
    }

    fn summary(&self, issuer_url: String) -> WorkloadAnchorSummary {
        let (source, key_ids) = match &self.source {
            WorkloadKeySource::Imported(keys) => ("imported", keys.key_ids()),
            WorkloadKeySource::Discovery => ("discovery", Vec::new()),
        };
        WorkloadAnchorSummary {
            issuer_url,
            source,
            key_ids,
        }
    }
}

async fn fetch(url: &str) -> Result<Vec<u8>, FedError> {
    let policy = EgressPolicy::embedded().map_err(|_| lookup_failed())?;
    let response = grdr_egress::send(
        &HttpRequest {
            method: "GET".into(),
            url: url.into(),
            content_type: String::new(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        &policy,
    )
    .await
    .map_err(|_| lookup_failed())?;
    if response.http_status != 200 {
        return Err(lookup_failed());
    }
    Ok(response.body)
}

fn lookup_failed() -> FedError {
    api_denied("OIDC discovery or JWKS fetch failed")
}

fn issuer_url(input: Option<&str>) -> Result<String, FedError> {
    let issuer = input.ok_or_else(|| api_bad_request("issuer_url is required"))?;
    if !issuer.starts_with("https://")
        || issuer
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(api_bad_request(
            "issuer_url must be an HTTPS issuer identifier",
        ));
    }
    validate_exact_endpoint_url(issuer, false)
        .map_err(|_| api_bad_request("issuer_url must be an HTTPS issuer identifier"))?;
    Ok(issuer.to_owned())
}

fn is_public_jwk(key: &Value) -> bool {
    const PRIVATE_FIELDS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
    key.as_object()
        .is_some_and(|fields| !PRIVATE_FIELDS.iter().any(|name| fields.contains_key(*name)))
}

fn public_jwks(jwks: Value) -> Result<ExternalJwkSet, FedError> {
    if !jwks
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| keys.iter().all(is_public_jwk))
    {
        return Err(api_bad_request("a JWKS must contain only public keys"));
    }
    let keys: ExternalJwkSet =
        serde_json::from_value(jwks).map_err(|_| api_bad_request("invalid signing JWKS"))?;
    keys.validate()
        .map_err(|e| api_bad_request(&e.to_string()))?;
    Ok(keys)
}

pub async fn register_trust_anchor(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<RegisterTrustAnchorRequest>,
) -> Result<Json<RegisterTrustAnchorResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = require_console_scope(auth.as_deref(), "identity:write")?;
    if req
        .tenant_id
        .as_ref()
        .is_some_and(|tenant| tenant != &ctx.tenant_id)
    {
        return Err(api_denied("cannot register trust for another organisation"));
    }
    let kind = req.kind;
    let kid = if matches!(kind, TrustAnchorKind::WorkloadOidc) {
        let issuer = issuer_url(req.issuer_url.as_deref())?;
        if issuer == st.runtime.read().await.issuer_url {
            return Err(api_bad_request(
                "the server issuer cannot be registered as an external issuer",
            ));
        }
        let imported = match (req.jwks, req.jwk) {
            (Some(keys), None) => Some(keys),
            (None, Some(key)) => Some(serde_json::json!({"keys": [key]})),
            (None, None) => None,
            (Some(_), Some(_)) => return Err(api_bad_request("provide either a JWK or a JWKS")),
        };
        let (source, kid) = if let Some(jwks) = imported {
            let keys = public_jwks(jwks)?;
            let kid = keys.key_ids().into_iter().next();
            (WorkloadKeySource::Imported(keys), kid)
        } else {
            (WorkloadKeySource::Discovery, None)
        };
        let anchor = WorkloadTrustAnchor {
            source,
            cache: Arc::default(),
        };
        let mut rt = st.runtime.write().await;
        let max_workload_issuers = rt.limits.federation.max_workload_issuers;
        change_tenant(&st, &mut rt, &ctx.tenant_id, |tenant| {
            if tenant.workload_trust_anchors.len() >= max_workload_issuers
                && !tenant.workload_trust_anchors.contains_key(&issuer)
            {
                return Err(api_denied("organisation workload issuer capacity reached"));
            }
            tenant.workload_trust_anchors.insert(issuer, anchor);
            Ok(())
        })?;
        kid
    } else {
        let mut rt = st.runtime.write().await;
        Some(change_tenant(&st, &mut rt, &ctx.tenant_id, |tenant| {
            register_ed25519_anchor(tenant, req)
        })?)
    };
    Ok(Json(RegisterTrustAnchorResponse {
        kind,
        kid,
        tenant_id: ctx.tenant_id.clone(),
    }))
}

fn register_ed25519_anchor(
    tenant: &mut TenantFederationState,
    req: RegisterTrustAnchorRequest,
) -> Result<String, FedError> {
    let jwk: OkpEd25519Jwk = req
        .jwk
        .filter(is_public_jwk)
        .and_then(|key| serde_json::from_value(key).ok())
        .ok_or_else(|| api_bad_request("this trust anchor requires one Ed25519 JWK"))?;
    jwk.public_key_bytes()
        .map_err(|e| api_bad_request(&e.to_string()))?;
    let kid = jwk.kid.clone();
    if kid.trim().is_empty() || req.jwks.is_some() {
        return Err(api_bad_request(
            "this trust anchor requires one JWK with a key ID",
        ));
    }
    let keys = match req.kind {
        TrustAnchorKind::IdpJag => tenant
            .trusted_idp_keys_by_issuer
            .entry(issuer_url(req.issuer_url.as_deref())?)
            .or_default(),
        TrustAnchorKind::SsfTransmitter => tenant
            .trusted_ssf_keys_by_issuer
            .entry(issuer_url(req.issuer_url.as_deref())?)
            .or_default(),
        TrustAnchorKind::HardwareCa => {
            let vendor = req
                .hardware_vendor
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| api_bad_request("hardware_vendor is required for a hardware CA"))?;
            tenant.trusted_hardware_ca_keys.entry(vendor).or_default()
        }
        TrustAnchorKind::WorkloadOidc => {
            return Err(api_bad_request("workload anchors require a key source"));
        }
    };
    keys.retain(|key| key.kid != kid);
    keys.push(jwk);
    Ok(kid)
}

pub async fn list_trust_anchors(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<WorkloadAnchorSummary>>, FedError> {
    st.ensure_healthy()?;
    let ctx = require_console_scope(auth.as_deref(), "identity:read")?;
    let rt = st.runtime.read().await;
    Ok(Json(
        rt.tenant(&ctx.tenant_id)
            .map(|tenant| {
                tenant
                    .workload_trust_anchors
                    .iter()
                    .map(|(issuer, anchor)| anchor.summary(issuer.clone()))
                    .collect()
            })
            .unwrap_or_default(),
    ))
}

pub async fn remove_trust_anchor(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<WorkloadAnchorRequest>,
) -> Result<Json<()>, FedError> {
    st.ensure_healthy()?;
    let ctx = require_console_scope(auth.as_deref(), "identity:write")?;
    if req
        .tenant_id
        .as_ref()
        .is_some_and(|tenant| tenant != &ctx.tenant_id)
    {
        return Err(api_denied("cannot remove trust for another organisation"));
    }
    let mut rt = st.runtime.write().await;
    change_tenant(&st, &mut rt, &ctx.tenant_id, |tenant| {
        tenant
            .workload_trust_anchors
            .remove(&req.issuer_url)
            .ok_or_else(|| api_not_found("workload issuer not registered"))?;
        Ok(())
    })?;
    Ok(Json(()))
}

fn change_tenant<T>(
    st: &FederationState,
    rt: &mut FederationRuntime,
    tenant_id: &str,
    change: impl FnOnce(&mut TenantFederationState) -> Result<T, FedError>,
) -> Result<T, FedError> {
    let mut candidate = rt.tenant(tenant_id).cloned().unwrap_or_else(|| {
        TenantFederationState::new(tenant_id, &rt.limits.federation.ssf_events_requested)
    });
    let result = change(&mut candidate)?;
    let previous = rt.tenants.insert(tenant_id.to_owned(), candidate);
    if let Err(err) = st.persist_runtime(rt) {
        if let Some(previous) = previous {
            rt.tenants.insert(tenant_id.to_owned(), previous);
        } else {
            rt.tenants.remove(tenant_id);
        }
        return Err(err);
    }
    Ok(result)
}

#[cfg(test)]
#[path = "trust_anchors_tests.rs"]
mod tests;
