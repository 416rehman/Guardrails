// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::verify_ed25519_raw;
use grdr_identity::jwt_keys::split_jwt_raw;
use grdr_ports::OrgId;
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, INGEST_PATH, ROTATE_DEVICE_KEY_PATH, TransportKeyCertificate,
};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use crate::auth::{
    DEVICE_CHECKIN, DEVICE_INGEST, ENROLL_HEADER, ServerSecurityConfig, bearer_token, live_ticket,
    single_header,
};
use crate::auth_principals::{resolve_console_principal, resolve_enrolment_principal};
use crate::bff::Bff;
use crate::connect_codec::extract_request_id;
use crate::connect_error::{WireEncoding, encode_connect_error};
use crate::federation::{self, FederationState};
use crate::routes::build_console_router_with_federation;
use crate::store::AppState;

const REST_INGEST_PATH: &str = "/v1/ingest";

pub(super) struct ActivePrimary {
    pub(super) app: AppState,
    pub(super) router: Router,
    pub(super) bff: Option<Arc<Bff>>,
}

/// Serves every organisation on one listener. Secondary organisations open on verified demand up
/// to the per-replica open budget and close on deletion or least-recently-used eviction; requests
/// are routed by verified credential/artifact or by an already-open routing key or hint.
pub(super) struct TenantListener {
    pub(super) primary: AppState,
    pub(super) primary_bff: Option<Arc<Bff>>,
    pub(super) federation: FederationState,
    pub(super) active_primary: RwLock<ActivePrimary>,
    pub(super) others: Arc<Mutex<BTreeMap<OrgId, Router>>>,
    pub(super) lru_order: Mutex<VecDeque<OrgId>>,
    pub(super) other_bffs: Mutex<BTreeMap<OrgId, Arc<Bff>>>,
    pub(super) federations: Mutex<BTreeMap<OrgId, FederationState>>,
    pub(super) deployment_orgs: Mutex<BTreeMap<String, OrgId>>,
    /// Immutable startup webhook ownership map: never cleared on LRU eviction.
    pub(super) declared_webhook_orgs: BTreeMap<String, Option<OrgId>>,
    /// `None` marks an instance id declared for two organisations: it is never routed.
    pub(super) webhook_orgs: Mutex<BTreeMap<String, Option<OrgId>>>,
    /// One lock per organisation, held while it opens, so the routing maps above are never
    /// locked across an open.
    pub(super) opening: Mutex<BTreeMap<OrgId, Arc<Mutex<()>>>>,
    pub(super) web_dir: Option<PathBuf>,
    pub(super) security: ServerSecurityConfig,
}

impl Drop for TenantListener {
    fn drop(&mut self) {
        crate::store::outbox::OutboxWorker::retire_owned_workers(self.primary.org_id());
        if let Ok(active) = self.active_primary.try_read() {
            crate::store::outbox::OutboxWorker::retire_owned_workers(active.app.org_id());
        }
    }
}

/// Where a request said it belongs. Only a verified credential, signed token, session/flow cookie,
/// deployment binding, or startup-declared webhook may open a secondary organisation; an unverified
/// hint routes only if already open on this replica and otherwise falls back to the primary
/// router without touching the directory.
pub(super) enum Target {
    Verified(String),
    Hint(String),
}

pub(crate) fn build_tenant_listener(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> Router {
    let primary_bff = security.bff.clone();
    let primary_router = build_console_router_with_federation(
        primary.clone(),
        web_dir.clone(),
        security.clone(),
        federation.clone(),
    );
    let others = primary.tenant_routers.clone();
    let mut deployment_map = BTreeMap::new();
    if primary.organisation.has_tenant_data() {
        deployment_map.insert(
            primary.fleet_replies.deployment_id().to_owned(),
            primary.org_id().clone(),
        );
    }
    let mut declared_webhook_orgs = BTreeMap::new();
    for declared in [
        crate::vpa::declared_instance_orgs(),
        crate::chat::declared_chat_instance_orgs(),
    ] {
        match declared {
            Ok(owners) => route_webhooks(&mut declared_webhook_orgs, owners),
            Err(err) => {
                tracing::error!(code = %err.code, "Declared webhook instances are not routed")
            }
        }
    }
    let webhook_map = declared_webhook_orgs.clone();
    let mut fed_map = BTreeMap::new();
    if primary.organisation.has_tenant_data() {
        fed_map.insert(primary.org_id().clone(), federation.clone());
    }

    let active_primary = RwLock::new(ActivePrimary {
        app: primary.clone(),
        router: primary_router,
        bff: primary_bff.clone(),
    });
    let listener = Arc::new(TenantListener {
        primary,
        primary_bff,
        federation,
        active_primary,
        others,
        lru_order: Mutex::new(VecDeque::new()),
        other_bffs: Mutex::new(BTreeMap::new()),
        federations: Mutex::new(fed_map),
        deployment_orgs: Mutex::new(deployment_map),
        declared_webhook_orgs,
        webhook_orgs: Mutex::new(webhook_map),
        opening: Mutex::new(BTreeMap::new()),
        web_dir,
        security,
    });
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(TenantListener::reconcile_forever(Arc::downgrade(&listener)));
    }
    Router::new().fallback(dispatch).with_state(listener)
}

/// Adds instances to the webhook routing map. VPA instances and chat callbacks share the map, so
/// an id that already routes to a different organisation is unrouted for good rather than
/// overwritten: neither organisation's webhooks may reach the other, even after one reopens.
pub(super) fn route_webhooks(
    map: &mut BTreeMap<String, Option<OrgId>>,
    owners: impl IntoIterator<Item = (String, OrgId)>,
) {
    for (instance, org) in owners {
        match map.get(&instance) {
            Some(None) => {}
            Some(Some(owner)) if owner != &org => {
                map.insert(instance.clone(), None);
                tracing::error!(
                    instance = %instance,
                    "A webhook instance id is declared for two organisations, so it is not routed; give each instance its own id"
                );
            }
            _ => {
                map.insert(instance, Some(org));
            }
        }
    }
}

async fn dispatch(State(listener): State<Arc<TenantListener>>, mut request: Request) -> Response {
    if let Err(err) = listener.sync_disk_primary().await {
        return encode_connect_error(
            WireEncoding::Json,
            &extract_request_id(request.headers()),
            &err,
        );
    }
    let (default_org, primary_router, primary_bff) = {
        let active = listener.active_primary.read().await;
        (
            active.app.org_id().clone(),
            active.router.clone(),
            active.bff.clone(),
        )
    };
    let path = request.uri().path().to_owned();

    let target = if let Some(id) = resolve_credential_org(&listener, &request, &path, &default_org)
    {
        Some(Target::Verified(id))
    } else if let Some(id) =
        resolve_bff_session_org(&listener, primary_bff.as_deref(), &path, request.headers()).await
    {
        Some(Target::Verified(id))
    } else if is_device_route(&path) {
        resolve_device_org(&listener, request.headers()).await
    } else if let Some(ticket) = live_ticket(&request) {
        ticket
            .split_once('.')
            .and_then(|(id, _)| OrgId::new(id).ok())
            .map(|id| Target::Hint(id.to_string()))
    } else if let Some(instance) = adapter_instance_id(&path) {
        match listener.declared_webhook_orgs.get(&instance) {
            Some(Some(id)) => Some(Target::Verified(id.to_string())),
            Some(None) => None,
            None => match listener.webhook_orgs.lock().await.get(&instance).cloned() {
                Some(Some(id)) => Some(Target::Hint(id.to_string())),
                Some(None) => None,
                None => {
                    explicit_org_hint(request.headers(), request.uri().query()).map(Target::Hint)
                }
            },
        }
    } else if is_federation_route(&path) {
        if path == federation::TOKEN_ROUTE || path == federation::DEVICE_AUTHORIZATION_ROUTE {
            let explicit = explicit_org_hint(request.headers(), request.uri().query());
            let (req, body_target) =
                resolve_federation_body_org(&listener, request, explicit).await;
            request = req;
            body_target
        } else {
            explicit_org_hint(request.headers(), request.uri().query()).map(Target::Hint)
        }
    } else {
        explicit_org_hint(request.headers(), request.uri().query()).map(Target::Hint)
    };

    let router = match target {
        Some(Target::Verified(id) | Target::Hint(id)) if id == default_org.as_str() => {
            Ok(primary_router)
        }
        Some(target) => listener.router_for(target, &primary_router).await,
        None => Ok(primary_router),
    };
    let router = match router {
        Ok(router) => router,
        Err(err) => {
            return encode_connect_error(
                WireEncoding::Json,
                &extract_request_id(request.headers()),
                &err,
            );
        }
    };
    match router.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

fn resolve_credential_org(
    listener: &TenantListener,
    request: &Request,
    path: &str,
    default_org: &OrgId,
) -> Option<String> {
    let headers = request.headers();
    if matches!(path, ENROL_DEVICE_PATH | DEVICE_CHECKIN | DEVICE_INGEST)
        && headers.contains_key(ENROLL_HEADER)
    {
        return resolve_enrolment_principal(&listener.security, headers, default_org, path)
            .map(|c| c.tenant_id);
    }
    let token = bearer_token(headers)?;
    if let Some(ctx) = resolve_console_principal(&listener.security, token, headers, default_org) {
        return Some(ctx.tenant_id);
    }
    resolve_operator_jwt_org(listener, token)
}

pub(super) fn resolve_operator_jwt_org(listener: &TenantListener, token: &str) -> Option<String> {
    let (header, _, signing_input, sig_arr) = split_jwt_raw(token).ok()?;
    if header.alg != "EdDSA" {
        return None;
    }
    let kid = header
        .kid
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())?;
    let (org, key_info) = listener
        .primary
        .operator_plane
        .deployment_key_organisation(kid)
        .ok()??;
    let raw_pk: [u8; 32] = STANDARD
        .decode(key_info.public_key_b64.trim())
        .ok()?
        .try_into()
        .ok()?;
    verify_ed25519_raw(&raw_pk, signing_input.as_bytes(), &sig_arr).ok()?;
    Some(org.to_string())
}

pub(super) async fn resolve_device_org(
    listener: &TenantListener,
    headers: &HeaderMap,
) -> Option<Target> {
    if let Some(cert) = single_header(headers, "grdr-cert")
        && let Some(dep_id) = TransportKeyCertificate::deployment_id_from_header_b64(cert)
    {
        if let Some(org) = listener.deployment_orgs.lock().await.get(&dep_id).cloned() {
            return Some(Target::Verified(org.to_string()));
        }
        if let Ok(Some(org)) = listener
            .primary
            .operator_plane
            .deployment_organisation(&dep_id)
        {
            listener
                .deployment_orgs
                .lock()
                .await
                .insert(dep_id, org.clone());
            return Some(Target::Verified(org.to_string()));
        }
    }
    explicit_org_hint(headers, None).map(Target::Hint)
}

async fn resolve_bff_session_org(
    listener: &TenantListener,
    primary_bff: Option<&Bff>,
    path: &str,
    headers: &HeaderMap,
) -> Option<String> {
    if let Some(bff) = primary_bff {
        if let Some(org) = bff.session_organisation(headers) {
            return Some(org.to_string());
        }
        if let Some(org) = bff.flow_organisation(headers, path) {
            return Some(org.to_string());
        }
    }
    for (org, bff) in listener.other_bffs.lock().await.iter() {
        if bff.owns_session(headers) {
            return Some(org.to_string());
        }
    }
    None
}

pub(super) async fn resolve_federation_body_org(
    listener: &TenantListener,
    request: Request,
    explicit_hint: Option<String>,
) -> (Request, Option<Target>) {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, listener.security.max_body_bytes).await else {
        return (
            Request::from_parts(parts, Body::empty()),
            explicit_hint.map(Target::Hint),
        );
    };
    let mut resolved = None;
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
        if let Some(device_code) = val.get("device_code").and_then(serde_json::Value::as_str) {
            if let Some(dep_id) = federation::device_code_deployment_id(device_code) {
                if let Some(org) = listener.deployment_orgs.lock().await.get(dep_id).cloned() {
                    resolved = Some(Target::Verified(org.to_string()));
                } else if let Ok(Some(org)) = listener
                    .primary
                    .operator_plane
                    .deployment_organisation(dep_id)
                {
                    listener
                        .deployment_orgs
                        .lock()
                        .await
                        .insert(dep_id.to_owned(), org.clone());
                    resolved = Some(Target::Verified(org.to_string()));
                }
            }
            if resolved.is_none() {
                let fed_entries: Vec<(OrgId, FederationState)> = listener
                    .federations
                    .lock()
                    .await
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (org, fed) in fed_entries {
                    if fed
                        .runtime
                        .read()
                        .await
                        .device_codes
                        .contains_key(device_code)
                    {
                        resolved = Some(Target::Hint(org.to_string()));
                        break;
                    }
                }
            }
        }
        if resolved.is_none()
            && let Some(subject_token) =
                val.get("subject_token").and_then(serde_json::Value::as_str)
            && let Some(org) = resolve_operator_jwt_org(listener, subject_token)
        {
            resolved = Some(Target::Verified(org));
        }
        if resolved.is_none() {
            resolved = val
                .get("org_id")
                .or_else(|| val.get("organisation_id"))
                .and_then(serde_json::Value::as_str)
                .and_then(|raw| OrgId::new(raw.trim()).ok())
                .map(|org| Target::Hint(org.to_string()))
                .or_else(|| explicit_hint.clone().map(Target::Hint));
        }
    } else {
        resolved = explicit_hint.map(Target::Hint);
    }
    (Request::from_parts(parts, Body::from(bytes)), resolved)
}

fn explicit_org_hint(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    if let Some(hdr) = single_header(headers, "x-grdr-org")
        && let Ok(org) = OrgId::new(hdr.trim())
    {
        return Some(org.to_string());
    }
    let query = query?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && matches!(k, "org_id" | "tenant_id")
            && let Ok(org) = OrgId::new(v.trim())
        {
            return Some(org.to_string());
        }
    }
    None
}

fn is_device_route(path: &str) -> bool {
    matches!(
        path,
        ENROL_DEVICE_PATH | CHECKIN_PATH | INGEST_PATH | ROTATE_DEVICE_KEY_PATH | REST_INGEST_PATH
    )
}

fn is_federation_route(path: &str) -> bool {
    federation::HINTED_ROUTES
        .iter()
        .chain([&crate::routes::mcp_server::PROTECTED_RESOURCE_METADATA_PATH])
        .any(|template| route_params(template, path).is_some())
}

/// The `{instance}` of a vendor route, which the instance's declaring organisation serves.
fn adapter_instance_id(path: &str) -> Option<String> {
    crate::vpa::INSTANCE_ROUTES
        .iter()
        .chain(crate::chat::INSTANCE_ROUTES)
        .find_map(|template| {
            route_params(template, path)?
                .first()
                .map(|id| (*id).to_owned())
        })
}

/// Matches `path` against a route template as the router declares it, returning the values of
/// its `{name}` segments in order.
fn route_params<'a>(template: &str, path: &'a str) -> Option<Vec<&'a str>> {
    let mut expected = template.split('/');
    let mut given = path.split('/');
    let mut params = Vec::new();
    loop {
        match (expected.next(), given.next()) {
            (None, None) => return Some(params),
            (Some(segment), Some(value))
                if segment.starts_with('{') && segment.ends_with('}') && !value.is_empty() =>
            {
                params.push(value);
            }
            (Some(segment), Some(value)) if segment == value => {}
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use grdr_ports::OrgId;

    use super::{adapter_instance_id, is_federation_route, route_webhooks};

    #[test]
    fn routing_keys_come_from_the_declared_route_templates() {
        assert_eq!(
            adapter_instance_id("/v1/adapters/copilot-studio/hooks-1/validate").as_deref(),
            Some("hooks-1")
        );
        assert_eq!(
            adapter_instance_id("/v1/adapters/chat/chat-1/callback").as_deref(),
            Some("chat-1")
        );
        assert_eq!(adapter_instance_id("/v1/adapters/chat//callback"), None);
        assert_eq!(
            adapter_instance_id("/v1/adapters/copilot-studio/hooks-1/undeclared"),
            None
        );
        assert!(is_federation_route("/scim/v2/Users/u-1"));
        assert!(is_federation_route(
            "/.well-known/oauth-protected-resource/mcp"
        ));
        assert!(!is_federation_route("/scim/v2/Users/u-1/extra"));
        assert!(!is_federation_route("/v1/findings"));
    }

    #[test]
    fn an_instance_id_shared_by_a_vpa_instance_and_a_chat_callback_is_not_routed() {
        let a = OrgId::new("org_a").unwrap();
        let b = OrgId::new("org_b").unwrap();
        let mut map = BTreeMap::new();
        route_webhooks(
            &mut map,
            [
                ("hooks-1".to_owned(), a.clone()),
                ("hooks-2".to_owned(), a.clone()),
            ],
        );
        route_webhooks(
            &mut map,
            [
                ("hooks-1".to_owned(), b.clone()),
                ("chat-1".to_owned(), b.clone()),
            ],
        );
        assert_eq!(map.get("hooks-1"), Some(&None));
        assert_eq!(map.get("hooks-2"), Some(&Some(a.clone())));
        assert_eq!(map.get("chat-1"), Some(&Some(b.clone())));
        route_webhooks(&mut map, [("hooks-2".to_owned(), a.clone())]);
        assert_eq!(
            map.get("hooks-2"),
            Some(&Some(a.clone())),
            "the same owner again is kept"
        );
        map.retain(|_, owner| owner.as_ref() != Some(&a));
        route_webhooks(&mut map, [("hooks-1".to_owned(), b.clone())]);
        assert_eq!(
            map.get("hooks-1"),
            Some(&None),
            "a contested id stays unrouted when one organisation reopens"
        );
    }
}
