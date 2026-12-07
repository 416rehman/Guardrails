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
use grdr_ports::OrgId;
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, INGEST_PATH, ROTATE_DEVICE_KEY_PATH, TransportKeyCertificate,
};
use tokio::sync::Mutex;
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

/// Serves every organisation on one listener. Secondary organisations open on authenticated demand up
/// to the per-replica open budget and close on deletion or least-recently-used eviction; requests
/// are routed by verified credential or by an already-open routing key or hint.
pub(super) struct TenantListener {
    pub(super) primary: AppState,
    pub(super) primary_router: Router,
    pub(super) primary_bff: Option<Arc<Bff>>,
    pub(super) federation: FederationState,
    pub(super) others: Arc<Mutex<BTreeMap<OrgId, Router>>>,
    pub(super) lru_order: Mutex<VecDeque<OrgId>>,
    pub(super) other_bffs: Mutex<BTreeMap<OrgId, Arc<Bff>>>,
    pub(super) federations: Mutex<BTreeMap<OrgId, FederationState>>,
    pub(super) deployment_orgs: Mutex<BTreeMap<String, OrgId>>,
    /// `None` marks an instance id declared for two organisations: it is never routed.
    pub(super) webhook_orgs: Mutex<BTreeMap<String, Option<OrgId>>>,
    /// One lock per organisation, held while it opens, so the routing maps above are never
    /// locked across an open.
    pub(super) opening: Mutex<BTreeMap<OrgId, Arc<Mutex<()>>>>,
    pub(super) web_dir: Option<PathBuf>,
    pub(super) security: ServerSecurityConfig,
}

/// Where a request said it belongs. Only a verified credential may open a secondary organisation or
/// be refused outright; an unverified hint or lookup key routes only if the organisation is
/// already open on this replica and otherwise falls back to the primary router without hitting the
/// directory, so hints cannot trigger storage allocation or reveal which organisations exist.
pub(super) enum Target {
    Credential(String),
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
    deployment_map.insert(
        primary.fleet_replies.deployment_id().to_owned(),
        primary.org_id().clone(),
    );
    let mut webhook_map = BTreeMap::new();
    for declared in [
        crate::vpa::declared_instance_orgs(),
        crate::chat::declared_chat_instance_orgs(),
    ] {
        match declared {
            Ok(owners) => route_webhooks(&mut webhook_map, owners),
            Err(err) => {
                tracing::error!(code = %err.code, "Declared webhook instances are not routed")
            }
        }
    }
    let mut fed_map = BTreeMap::new();
    fed_map.insert(primary.org_id().clone(), federation.clone());

    let listener = Arc::new(TenantListener {
        primary,
        primary_router,
        primary_bff,
        federation,
        others,
        lru_order: Mutex::new(VecDeque::new()),
        other_bffs: Mutex::new(BTreeMap::new()),
        federations: Mutex::new(fed_map),
        deployment_orgs: Mutex::new(deployment_map),
        webhook_orgs: Mutex::new(webhook_map),
        opening: Mutex::new(BTreeMap::new()),
        web_dir,
        security,
    });
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(listener.clone().reconcile_forever());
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
    let default_org = listener.primary.org_id().clone();
    let path = request.uri().path().to_owned();

    let target = if let Some(id) = resolve_credential_org(&listener, &request, &path, &default_org)
    {
        Some(Target::Credential(id))
    } else if let Some(id) = resolve_bff_session_org(&listener, request.headers()).await {
        Some(Target::Credential(id))
    } else if is_device_route(&path) {
        resolve_device_org(&listener, request.headers())
            .await
            .map(Target::Hint)
    } else if let Some(ticket) = live_ticket(&request) {
        ticket
            .split_once('.')
            .and_then(|(id, _)| OrgId::new(id).ok())
            .map(|id| Target::Hint(id.to_string()))
    } else if let Some(instance) = adapter_instance_id(&path) {
        let found = listener
            .webhook_orgs
            .lock()
            .await
            .get(&instance)
            .cloned()
            .flatten();
        found
            .map(|id| id.to_string())
            .or_else(|| explicit_org_hint(request.headers(), request.uri().query()))
            .map(Target::Hint)
    } else if is_federation_route(&path) {
        match explicit_org_hint(request.headers(), request.uri().query()) {
            Some(id) => Some(Target::Hint(id)),
            None if path == federation::TOKEN_ROUTE
                || path == federation::DEVICE_AUTHORIZATION_ROUTE =>
            {
                let (req, body_org) = resolve_federation_body_org(&listener, request).await;
                request = req;
                body_org.map(Target::Hint)
            }
            None => None,
        }
    } else {
        explicit_org_hint(request.headers(), request.uri().query()).map(Target::Hint)
    };

    let router = match target {
        Some(Target::Credential(id) | Target::Hint(id)) if id == default_org.as_str() => {
            Ok(listener.primary_router.clone())
        }
        Some(target) => listener.router_for(target).await,
        None => Ok(listener.primary_router.clone()),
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
    let ctx = if matches!(path, ENROL_DEVICE_PATH | DEVICE_CHECKIN | DEVICE_INGEST)
        && headers.contains_key(ENROLL_HEADER)
    {
        resolve_enrolment_principal(&listener.security, headers, default_org, path)
    } else {
        bearer_token(headers).and_then(|token| {
            resolve_console_principal(&listener.security, token, headers, default_org)
        })
    };
    ctx.map(|c| c.tenant_id)
}

async fn resolve_device_org(listener: &TenantListener, headers: &HeaderMap) -> Option<String> {
    if let Some(cert) = single_header(headers, "grdr-cert")
        && let Some(dep_id) = TransportKeyCertificate::deployment_id_from_header_b64(cert)
        && let Some(org) = listener.deployment_orgs.lock().await.get(&dep_id).cloned()
    {
        return Some(org.to_string());
    }
    explicit_org_hint(headers, None)
}

async fn resolve_bff_session_org(listener: &TenantListener, headers: &HeaderMap) -> Option<String> {
    if listener
        .primary_bff
        .as_deref()
        .is_some_and(|bff| bff.owns_session(headers))
    {
        return Some(listener.primary.org_id().to_string());
    }
    for (org, bff) in listener.other_bffs.lock().await.iter() {
        if bff.owns_session(headers) {
            return Some(org.to_string());
        }
    }
    None
}

async fn resolve_federation_body_org(
    listener: &TenantListener,
    request: Request,
) -> (Request, Option<String>) {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, listener.security.max_body_bytes).await else {
        return (Request::from_parts(parts, Body::empty()), None);
    };
    let mut org_hint = None;
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
        org_hint = val
            .get("org_id")
            .or_else(|| val.get("organisation_id"))
            .and_then(serde_json::Value::as_str)
            .and_then(|raw| OrgId::new(raw.trim()).ok())
            .map(|org| org.to_string());
        if org_hint.is_none()
            && let Some(device_code) = val.get("device_code").and_then(serde_json::Value::as_str)
        {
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
                    org_hint = Some(org.to_string());
                    break;
                }
            }
        }
    }
    (Request::from_parts(parts, Body::from(bytes)), org_hint)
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
