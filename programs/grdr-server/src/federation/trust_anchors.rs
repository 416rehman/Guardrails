// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use grdr_egress::{EgressPolicy, HttpRequest, validate_url};
use grdr_identity::ceiling_ref::is_safe_resource_string;
use grdr_identity::http_security::validate_exact_endpoint_url;
use grdr_identity::jwt_keys::{ExternalJwkSet, OkpEd25519Jwk};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;
use url::{Host, Url};

use crate::auth::AuthContext;

use super::attestation::{self, HardwareTrustRoot};
use super::runtime::{
    api_bad_request, api_denied, api_not_found, console_caller, update_tenant_persisted,
};
use super::types::{FedError, FederationState, TenantFederationState};

const MAX_OIDC_DOCUMENT_BYTES: usize = 1_048_576;
const MAX_KEYS_PER_ANCHOR: usize = 16;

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

#[derive(Deserialize)]
pub struct RegisterTrustAnchorRequest {
    kind: TrustAnchorKind,
    jwk: Option<Value>,
    jwks: Option<Value>,
    issuer_url: Option<String>,
    hardware_vendor: Option<String>,
    certificate_pem: Option<String>,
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

impl fmt::Debug for RegisterTrustAnchorRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterTrustAnchorRequest")
            .field("kind", &self.kind)
            .field("jwk", &self.jwk.as_ref().map(|_| "[REDACTED]"))
            .field("jwks", &self.jwks.as_ref().map(|_| "[REDACTED]"))
            .field("issuer_url", &self.issuer_url)
            .field("hardware_vendor", &self.hardware_vendor)
            .field(
                "certificate_pem",
                &self.certificate_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tenant_id", &self.tenant_id)
            .finish()
    }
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
                if discovery.issuer != issuer
                    || !is_safe_resource_string(&discovery.jwks_uri)
                    || validate_exact_endpoint_url(&discovery.jwks_uri, false).is_err()
                {
                    return Err(api_denied(
                        "OIDC discovery issuer does not match registered issuer or has invalid jwks_uri",
                    ));
                }
                let jwks = serde_json::from_slice(&fetch_document(&discovery.jwks_uri).await?)
                    .map_err(|_| lookup_failed())?;
                let keys = ExternalJwkSet::from_public_json(&jwks).map_err(|_| lookup_failed())?;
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
    let policy = EgressPolicy::embedded()
        .map_err(|_| lookup_failed())?
        .with_max_response_bytes_cap(MAX_OIDC_DOCUMENT_BYTES);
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
    if let Some(content_type) = response.headers.get("content-type") {
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            media_type.as_str(),
            "application/json" | "application/jwk-set+json"
        ) {
            return Err(lookup_failed());
        }
    }
    Ok(response.body)
}

fn lookup_failed() -> FedError {
    api_denied("OIDC discovery or JWKS fetch failed")
}

fn canonical_issuer_key(raw: &str) -> Result<String, FedError> {
    let url = Url::parse(raw)
        .map_err(|_| api_bad_request("issuer_url must be an HTTPS issuer identifier"))?;
    let host = match url.host() {
        Some(Host::Domain(d)) => d.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => format!("[{ip}]"),
        None => return Err(api_bad_request("issuer_url must include a host")),
    };
    let port_suffix = match url.port() {
        Some(port) if port != 443 => format!(":{port}"),
        _ => String::new(),
    };
    let path = url.path().trim_end_matches('/');
    Ok(format!("{}://{host}{port_suffix}{path}", url.scheme()))
}

fn reject_self_issuer(issuer: &str, server_issuer: &str) -> Result<(), FedError> {
    if canonical_issuer_key(issuer)? == canonical_issuer_key(server_issuer)? {
        return Err(api_bad_request(
            "the server issuer cannot be registered as an external issuer",
        ));
    }
    Ok(())
}

fn ensure_map_capacity<V>(
    map: &BTreeMap<String, V>,
    key: &str,
    max_entries: usize,
) -> Result<(), FedError> {
    if map.len() >= max_entries && !map.contains_key(key) {
        return Err(api_denied("organisation trust anchor capacity reached"));
    }
    Ok(())
}

fn issuer_url(input: Option<&str>) -> Result<String, FedError> {
    let issuer = input.ok_or_else(|| api_bad_request("issuer_url is required"))?;
    if !issuer.starts_with("https://")
        || issuer
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || !is_safe_resource_string(issuer)
    {
        return Err(api_bad_request(
            "issuer_url must be an HTTPS issuer identifier",
        ));
    }
    validate_exact_endpoint_url(issuer, false)
        .map_err(|_| api_bad_request("issuer_url must be an HTTPS issuer identifier"))?;
    let egress_policy =
        EgressPolicy::embedded().map_err(|_| api_bad_request("egress policy unavailable"))?;
    validate_url(issuer, &egress_policy)
        .map_err(|_| api_bad_request("issuer_url must be a public HTTPS endpoint"))?;
    Ok(issuer.to_owned())
}

pub async fn register_trust_anchor(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<RegisterTrustAnchorRequest>,
) -> Result<Json<RegisterTrustAnchorResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    if req
        .tenant_id
        .as_ref()
        .is_some_and(|tenant| tenant != &ctx.tenant_id)
    {
        return Err(api_denied("cannot register trust for another organisation"));
    }
    let kind = req.kind;
    let kid = if matches!(kind, TrustAnchorKind::WorkloadOidc) {
        if req.hardware_vendor.is_some() || req.certificate_pem.is_some() {
            return Err(api_bad_request(
                "hardware_vendor and certificate_pem apply only to hardware_ca anchors",
            ));
        }
        let issuer = issuer_url(req.issuer_url.as_deref())?;
        let server_issuer = st.runtime.read().await.issuer_url.clone();
        reject_self_issuer(&issuer, &server_issuer)?;
        let imported = match (req.jwks, req.jwk) {
            (Some(keys), None) => Some(keys),
            (None, Some(key)) => Some(serde_json::json!({"keys": [key]})),
            (None, None) => None,
            (Some(_), Some(_)) => return Err(api_bad_request("provide either a JWK or a JWKS")),
        };
        let (source, kid) = if let Some(jwks) = imported {
            let keys = ExternalJwkSet::from_public_json(&jwks)
                .map_err(|error| api_bad_request(&error.to_string()))?;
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
        update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            ensure_map_capacity(
                &tenant.workload_trust_anchors,
                &issuer,
                max_workload_issuers,
            )?;
            tenant.workload_trust_anchors.insert(issuer, anchor);
            Ok(())
        })?;
        kid
    } else if matches!(kind, TrustAnchorKind::HardwareCa) {
        let mut rt = st.runtime.write().await;
        let max_vendors = rt.limits.federation.max_workload_issuers;
        let max_roots = rt.limits.federation.max_hardware_roots;
        Some(update_tenant_persisted(
            &st,
            &mut rt,
            &ctx.tenant_id,
            |tenant| register_hardware_root(tenant, req, max_vendors, max_roots),
        )?)
    } else {
        let mut rt = st.runtime.write().await;
        let max_workload_issuers = rt.limits.federation.max_workload_issuers;
        let server_issuer = rt.issuer_url.clone();
        Some(update_tenant_persisted(
            &st,
            &mut rt,
            &ctx.tenant_id,
            |tenant| register_ed25519_anchor(tenant, req, max_workload_issuers, &server_issuer),
        )?)
    };
    Ok(Json(RegisterTrustAnchorResponse {
        kind,
        kid,
        tenant_id: ctx.tenant_id.clone(),
    }))
}

fn register_hardware_root(
    tenant: &mut TenantFederationState,
    req: RegisterTrustAnchorRequest,
    max_vendors: usize,
    max_roots: usize,
) -> Result<String, FedError> {
    if req.issuer_url.is_some() || req.jwk.is_some() || req.jwks.is_some() {
        return Err(api_bad_request(
            "a hardware_ca anchor is a certificate_pem root, not a key or issuer",
        ));
    }
    let vendor = req
        .hardware_vendor
        .as_deref()
        .filter(|vendor| attestation::vendor(vendor).is_some())
        .ok_or_else(|| api_bad_request("hardware_vendor is not a supported attestation vendor"))?;
    let pem = req
        .certificate_pem
        .as_deref()
        .ok_or_else(|| api_bad_request("a hardware_ca anchor requires certificate_pem"))?;
    let root = HardwareTrustRoot::from_pem(pem, Timestamp::now().as_second())
        .map_err(|error| api_bad_request(error.reason()))?;
    ensure_map_capacity(&tenant.trusted_hardware_roots, vendor, max_vendors)?;
    let roots = tenant
        .trusted_hardware_roots
        .entry(vendor.to_owned())
        .or_default();
    if roots.len() >= max_roots && !roots.iter().any(|existing| existing.id == root.id) {
        return Err(api_denied("per-vendor attestation root capacity reached"));
    }
    roots.retain(|existing| existing.id != root.id);
    let id = root.id.clone();
    roots.push(root);
    Ok(id)
}

fn register_ed25519_anchor(
    tenant: &mut TenantFederationState,
    req: RegisterTrustAnchorRequest,
    max_issuers: usize,
    server_issuer: &str,
) -> Result<String, FedError> {
    if req.certificate_pem.is_some() {
        return Err(api_bad_request(
            "certificate_pem applies only to hardware_ca anchors",
        ));
    }
    if req.jwks.is_some() {
        return Err(api_bad_request(
            "this trust anchor requires one JWK, not jwks",
        ));
    }
    let raw_jwk = req
        .jwk
        .as_ref()
        .ok_or_else(|| api_bad_request("this trust anchor requires one Ed25519 JWK"))?;
    let jwk =
        OkpEd25519Jwk::from_public_json(raw_jwk).map_err(|e| api_bad_request(&e.to_string()))?;
    jwk.public_key_bytes()
        .map_err(|e| api_bad_request(&e.to_string()))?;
    let kid = jwk.kid.clone();
    let keys = match req.kind {
        TrustAnchorKind::IdpJag => {
            if req.hardware_vendor.is_some() {
                return Err(api_bad_request(
                    "hardware_vendor applies only to hardware_ca anchors",
                ));
            }
            let issuer = issuer_url(req.issuer_url.as_deref())?;
            reject_self_issuer(&issuer, server_issuer)?;
            ensure_map_capacity(&tenant.trusted_idp_keys_by_issuer, &issuer, max_issuers)?;
            tenant.trusted_idp_keys_by_issuer.entry(issuer).or_default()
        }
        TrustAnchorKind::SsfTransmitter => {
            if req.hardware_vendor.is_some() {
                return Err(api_bad_request(
                    "hardware_vendor applies only to hardware_ca anchors",
                ));
            }
            let issuer = issuer_url(req.issuer_url.as_deref())?;
            reject_self_issuer(&issuer, server_issuer)?;
            ensure_map_capacity(&tenant.trusted_ssf_keys_by_issuer, &issuer, max_issuers)?;
            tenant.trusted_ssf_keys_by_issuer.entry(issuer).or_default()
        }
        TrustAnchorKind::HardwareCa | TrustAnchorKind::WorkloadOidc => {
            return Err(api_bad_request(
                "this trust anchor needs its own key source",
            ));
        }
    };
    if keys.len() >= MAX_KEYS_PER_ANCHOR && !keys.iter().any(|key| key.kid == kid) {
        return Err(api_denied("per-anchor key capacity reached"));
    }
    keys.retain(|key| key.kid != kid);
    keys.push(jwk);
    Ok(kid)
}

pub async fn list_trust_anchors(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<WorkloadAnchorSummary>>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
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
    let ctx = console_caller(auth.as_deref())?;
    if req
        .tenant_id
        .as_ref()
        .is_some_and(|tenant| tenant != &ctx.tenant_id)
    {
        return Err(api_denied("cannot remove trust for another organisation"));
    }
    let mut rt = st.runtime.write().await;
    update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        tenant
            .workload_trust_anchors
            .remove(&req.issuer_url)
            .ok_or_else(|| api_not_found("workload issuer not registered"))?;
        Ok(())
    })?;
    Ok(Json(()))
}

#[cfg(test)]
#[path = "trust_anchors_tests.rs"]
mod tests;
