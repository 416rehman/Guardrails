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
use crate::store::AuditActor;

use super::attestation::{self, HardwareTrustRoot};
use super::enrol_commit::{audit_entry, audit_text};
use super::enrol_rules::RuleSpec;
use super::runtime::{
    api_bad_request, api_denied, api_internal, api_not_found, audit_actor, console_caller,
    update_tenant_persisted,
};
use super::types::{FedError, FederationState, TenantFederationState};

const MAX_OIDC_DOCUMENT_BYTES: usize = 1_048_576;
const MAX_KEYS_PER_ANCHOR: usize = 16;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
const AUDIT_ANCHOR_REGISTERED: &str = "identity.trust_anchor.registered";
const AUDIT_ANCHOR_REMOVED: &str = "identity.trust_anchor.removed";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WorkloadTrustAnchor {
    source: WorkloadKeySource,
    #[serde(skip)]
    cache: Arc<Mutex<Option<CachedKeys>>>,
    #[serde(skip)]
    refresh_lock: Arc<Mutex<()>>,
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

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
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
#[serde(deny_unknown_fields)]
pub struct WorkloadAnchorRequest {
    kind: Option<TrustAnchorKind>,
    issuer_url: Option<String>,
    hardware_vendor: Option<String>,
    root_id: Option<String>,
    tenant_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WorkloadAnchorSummary {
    kind: TrustAnchorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    key_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hardware_vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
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
                if let Some(keys) = self.cached_keys().await {
                    return Ok(keys);
                }
                let _refresh = self.refresh_lock.lock().await;
                if let Some(keys) = self.cached_keys().await {
                    return Ok(keys);
                }
                let discovery_url = format!(
                    "{}/.well-known/openid-configuration",
                    issuer.trim_end_matches('/')
                );
                let doc_bytes =
                    tokio::time::timeout(DISCOVERY_TIMEOUT, fetch_document(&discovery_url))
                        .await
                        .map_err(|_| lookup_failed())??;
                let discovery: DiscoveryDocument =
                    serde_json::from_slice(&doc_bytes).map_err(|_| lookup_failed())?;
                if discovery.issuer != issuer
                    || !is_safe_resource_string(&discovery.jwks_uri)
                    || validate_exact_endpoint_url(&discovery.jwks_uri, false).is_err()
                {
                    return Err(api_denied(
                        "OIDC discovery issuer does not match registered issuer or has invalid jwks_uri",
                    ));
                }
                let jwks_bytes =
                    tokio::time::timeout(DISCOVERY_TIMEOUT, fetch_document(&discovery.jwks_uri))
                        .await
                        .map_err(|_| lookup_failed())??;
                let jwks = serde_json::from_slice(&jwks_bytes).map_err(|_| lookup_failed())?;
                let keys = ExternalJwkSet::from_public_json(&jwks).map_err(|_| lookup_failed())?;
                let keys = Arc::new(keys);
                let expires = Instant::now().checked_add(ttl).ok_or_else(lookup_failed)?;
                *self.cache.lock().await = Some(CachedKeys {
                    expires,
                    keys: Arc::clone(&keys),
                });
                Ok(keys)
            }
        }
    }

    async fn cached_keys(&self) -> Option<Arc<ExternalJwkSet>> {
        self.cache
            .lock()
            .await
            .as_ref()
            .filter(|entry| entry.expires > Instant::now())
            .map(|entry| Arc::clone(&entry.keys))
    }

    fn summary(&self, issuer_url: String) -> WorkloadAnchorSummary {
        let (source, key_ids) = match &self.source {
            WorkloadKeySource::Imported(keys) => ("imported", keys.key_ids()),
            WorkloadKeySource::Discovery => ("discovery", Vec::new()),
        };
        WorkloadAnchorSummary {
            kind: TrustAnchorKind::WorkloadOidc,
            issuer_url: Some(issuer_url),
            source: Some(source),
            key_ids,
            hardware_vendor: None,
            root_id: None,
            subject: None,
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
    let actor = audit_actor(auth.as_deref())?;
    let now = Timestamp::now();
    let kid = if matches!(kind, TrustAnchorKind::WorkloadOidc) {
        if req.hardware_vendor.is_some() || req.certificate_pem.is_some() {
            return Err(api_bad_request(
                "hardware_vendor and certificate_pem apply only to hardware_ca anchors",
            ));
        }
        let issuer = issuer_url(req.issuer_url.as_deref())?;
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
            refresh_lock: Arc::default(),
        };
        let mut store = st.app.inner.write().await;
        let mut rt = st.runtime.write().await;
        reject_self_issuer(&issuer, &rt.issuer_url)?;
        let prev_tenant = rt.tenants.get(&ctx.tenant_id).cloned();
        let max_workload_issuers = rt.limits.federation.max_workload_issuers;
        update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            ensure_map_capacity(
                &tenant.workload_trust_anchors,
                &issuer,
                max_workload_issuers,
            )?;
            tenant.workload_trust_anchors.insert(issuer.clone(), anchor);
            Ok(())
        })?;
        append_anchor_audit_or_rollback(
            &st,
            &mut store,
            &mut rt,
            AnchorAudit {
                tenant_id: &ctx.tenant_id,
                prev_tenant,
                kind: AUDIT_ANCHOR_REGISTERED,
                actor: &actor,
                target: &issuer,
                summary: format!("Registered workload_oidc anchor `{}`", audit_text(&issuer)),
                now,
            },
        )?;
        kid
    } else if matches!(kind, TrustAnchorKind::HardwareCa) {
        let vendor_name = req.hardware_vendor.clone().unwrap_or_default();
        let mut store = st.app.inner.write().await;
        let mut rt = st.runtime.write().await;
        let prev_tenant = rt.tenants.get(&ctx.tenant_id).cloned();
        let max_vendors = attestation::VENDORS.len();
        let max_roots = rt.limits.federation.max_hardware_roots;
        let id = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            register_hardware_root(tenant, req, max_vendors, max_roots)
        })?;
        append_anchor_audit_or_rollback(
            &st,
            &mut store,
            &mut rt,
            AnchorAudit {
                tenant_id: &ctx.tenant_id,
                prev_tenant,
                kind: AUDIT_ANCHOR_REGISTERED,
                actor: &actor,
                target: &id,
                summary: format!(
                    "Registered hardware_ca root `{}` for `{}`",
                    audit_text(&id),
                    audit_text(&vendor_name)
                ),
                now,
            },
        )?;
        Some(id)
    } else {
        let mut store = st.app.inner.write().await;
        let mut rt = st.runtime.write().await;
        let prev_tenant = rt.tenants.get(&ctx.tenant_id).cloned();
        let max_workload_issuers = rt.limits.federation.max_workload_issuers;
        let server_issuer = rt.issuer_url.clone();
        let kid = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            register_ed25519_anchor(tenant, req, max_workload_issuers, &server_issuer)
        })?;
        append_anchor_audit_or_rollback(
            &st,
            &mut store,
            &mut rt,
            AnchorAudit {
                tenant_id: &ctx.tenant_id,
                prev_tenant,
                kind: AUDIT_ANCHOR_REGISTERED,
                actor: &actor,
                target: &kid,
                summary: format!("Registered {kind:?} anchor `{}`", audit_text(&kid)),
                now,
            },
        )?;
        Some(kid)
    };
    Ok(Json(RegisterTrustAnchorResponse {
        kind,
        kid,
        tenant_id: ctx.tenant_id.clone(),
    }))
}

struct AnchorAudit<'a> {
    tenant_id: &'a str,
    prev_tenant: Option<TenantFederationState>,
    kind: &'a str,
    actor: &'a AuditActor,
    target: &'a str,
    summary: String,
    now: Timestamp,
}

fn append_anchor_audit_or_rollback(
    st: &FederationState,
    store: &mut crate::store::StoreData,
    rt: &mut super::types::FederationRuntime,
    audit: AnchorAudit<'_>,
) -> Result<(), FedError> {
    let entry = audit_entry(
        audit.kind,
        audit.actor,
        audit.target,
        audit.summary,
        audit.tenant_id,
        audit.now,
    );
    if let Err(err) = st.app.append_endpoint_audit(store, &[entry]) {
        match audit.prev_tenant {
            Some(previous) => {
                rt.tenants.insert(audit.tenant_id.to_owned(), previous);
            }
            None => {
                rt.tenants.remove(audit.tenant_id);
            }
        }
        return Err(match st.persist_runtime(rt) {
            Ok(()) => api_internal(&err.message),
            Err(rb_err) => api_internal(&format!(
                "{}; rollback failed: {}",
                err.message,
                rb_err.0.message()
            )),
        });
    }
    Ok(())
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
    let mut out = Vec::new();
    if let Some(tenant) = rt.tenant(&ctx.tenant_id) {
        out.extend(
            tenant
                .workload_trust_anchors
                .iter()
                .map(|(issuer, anchor)| anchor.summary(issuer.clone())),
        );
        for (vendor, roots) in &tenant.trusted_hardware_roots {
            for root in roots {
                out.push(WorkloadAnchorSummary {
                    kind: TrustAnchorKind::HardwareCa,
                    issuer_url: None,
                    source: None,
                    key_ids: Vec::new(),
                    hardware_vendor: Some(vendor.clone()),
                    root_id: Some(root.id.clone()),
                    subject: Some(root.subject.clone()),
                });
            }
        }
    }
    Ok(Json(out))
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
    let actor = audit_actor(auth.as_deref())?;
    let now = Timestamp::now();
    let mut store = st.app.inner.write().await;
    let mut rt = st.runtime.write().await;
    let prev_tenant = rt.tenants.get(&ctx.tenant_id).cloned();
    let has_hardware_fields = req.hardware_vendor.is_some() || req.root_id.is_some();
    match req.kind {
        Some(TrustAnchorKind::HardwareCa) => {
            if req.issuer_url.is_some() {
                return Err(api_bad_request(
                    "provide hardware_vendor and root_id for hardware_ca removal",
                ));
            }
        }
        Some(TrustAnchorKind::WorkloadOidc) => {
            if has_hardware_fields {
                return Err(api_bad_request(
                    "hardware_vendor and root_id apply only to hardware_ca removal",
                ));
            }
        }
        Some(TrustAnchorKind::IdpJag | TrustAnchorKind::SsfTransmitter) => {
            return Err(api_bad_request(
                "remove_trust_anchor supports workload_oidc and hardware_ca anchors",
            ));
        }
        None if has_hardware_fields && req.issuer_url.is_some() => {
            return Err(api_bad_request(
                "provide either issuer_url or hardware_vendor and root_id",
            ));
        }
        None => {}
    }
    let is_hardware = req.kind == Some(TrustAnchorKind::HardwareCa) || has_hardware_fields;
    if is_hardware {
        let vendor = req
            .hardware_vendor
            .as_deref()
            .filter(|v| attestation::vendor(v).is_some())
            .ok_or_else(|| api_bad_request("hardware_vendor is required"))?;
        let root_id = req
            .root_id
            .as_deref()
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| api_bad_request("root_id is required"))?;
        let removed_rules = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            let roots = tenant
                .trusted_hardware_roots
                .get_mut(vendor)
                .ok_or_else(|| api_not_found("hardware attestation root not found"))?;
            let before = roots.len();
            roots.retain(|root| root.id != root_id);
            if roots.len() == before {
                return Err(api_not_found("hardware attestation root not found"));
            }
            let vendor_empty = roots.is_empty();
            if vendor_empty {
                tenant.trusted_hardware_roots.remove(vendor);
            }
            Ok(prune_hardware_rules(tenant, vendor, root_id, vendor_empty))
        })?;
        let summary = format!(
            "Removed hardware_ca root `{}` for `{}` ({removed_rules} rule(s) removed)",
            audit_text(root_id),
            audit_text(vendor)
        );
        append_anchor_audit_or_rollback(
            &st,
            &mut store,
            &mut rt,
            AnchorAudit {
                tenant_id: &ctx.tenant_id,
                prev_tenant,
                kind: AUDIT_ANCHOR_REMOVED,
                actor: &actor,
                target: root_id,
                summary,
                now,
            },
        )?;
    } else {
        let issuer = req
            .issuer_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
            .ok_or_else(|| api_bad_request("issuer_url is required"))?;
        let removed_rules = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            tenant
                .workload_trust_anchors
                .remove(issuer)
                .ok_or_else(|| api_not_found("workload issuer not registered"))?;
            Ok(prune_workload_rules(tenant, issuer))
        })?;
        let summary = format!(
            "Removed workload_oidc anchor `{}` ({removed_rules} rule(s) removed)",
            audit_text(issuer)
        );
        append_anchor_audit_or_rollback(
            &st,
            &mut store,
            &mut rt,
            AnchorAudit {
                tenant_id: &ctx.tenant_id,
                prev_tenant,
                kind: AUDIT_ANCHOR_REMOVED,
                actor: &actor,
                target: issuer,
                summary,
                now,
            },
        )?;
    }
    Ok(Json(()))
}

fn prune_workload_rules(tenant: &mut TenantFederationState, removed_issuer: &str) -> usize {
    let mut removed = 0usize;
    tenant.enrolment_rules.retain(|_, rule| match &rule.spec {
        RuleSpec::WorkloadOidc { issuer, .. } if issuer == removed_issuer => {
            removed = removed.saturating_add(1);
            false
        }
        _ => true,
    });
    removed
}

fn prune_hardware_rules(
    tenant: &mut TenantFederationState,
    vendor: &str,
    removed_root_id: &str,
    vendor_empty: bool,
) -> usize {
    let mut removed = 0usize;
    tenant
        .enrolment_rules
        .retain(|_, rule| match &mut rule.spec {
            RuleSpec::AttestedHardware {
                hardware_vendor,
                accepted_root_ids,
                ..
            } if hardware_vendor == vendor => {
                if vendor_empty {
                    removed = removed.saturating_add(1);
                    return false;
                }
                if !accepted_root_ids.is_empty() {
                    accepted_root_ids.retain(|id| id != removed_root_id);
                    if accepted_root_ids.is_empty() {
                        removed = removed.saturating_add(1);
                        return false;
                    }
                }
                true
            }
            _ => true,
        });
    removed
}

#[cfg(test)]
#[path = "trust_anchors_tests.rs"]
mod tests;
