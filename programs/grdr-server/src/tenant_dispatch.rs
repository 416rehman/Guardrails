// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "tenant_verify.rs"]
mod verify;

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
    CHECKIN_PATH, ENROL_DEVICE_PATH, INGEST_PATH, PENDING_COMMANDS_PATH, REPORT_UPDATE_PATH,
    ROTATE_DEVICE_KEY_PATH,
};
use grdr_wire::enrolment_file::{ENROLMENT_CREDENTIAL_HEADER, ENROLMENT_VERIFY_PATH};
use jiff::Timestamp;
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
use crate::http_routes::{OwnerModule, RouteTableError, try_path_for, validate_boot_routes};
use crate::routes::try_build_console_router_with_federation;
use crate::store::{AppState, LiveAppState};
#[cfg(test)]
pub(super) use verify::resolve_operator_jwt_org as resolve_operator_jwt_org_for_test;
use verify::{
    resolve_enrolment_token_org, resolve_operator_jwt_org, verify_enrolled_device_request,
};

const REST_INGEST_PATH: &str = "/v1/ingest";

pub(super) struct ActivePrimary {
    pub(super) app: AppState,
    pub(super) router: Router,
    pub(super) bff: Option<Arc<Bff>>,
    pub(super) federation: FederationState,
}

/// Serves every organisation on one listener. Secondary organisations open on verified demand up
/// to the per-replica open budget and close on deletion or least-recently-used eviction; requests
/// are routed by verified credential/artifact or by an already-open routing key or hint.
pub(super) struct TenantListener {
    pub(super) primary: AppState,
    pub(super) live: LiveAppState,
    pub(super) primary_bff: Option<Arc<Bff>>,
    pub(super) federation: FederationState,
    pub(super) active_primary: RwLock<ActivePrimary>,
    pub(super) others: Arc<Mutex<BTreeMap<OrgId, Router>>>,
    pub(super) other_apps: Arc<std::sync::Mutex<BTreeMap<OrgId, AppState>>>,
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
    /// Per-organisation generation bumped on close, preventing an in-flight open from committing
    /// after a concurrent close or deletion.
    pub(super) org_epochs: Mutex<BTreeMap<OrgId, u64>>,
    /// Serialises embedded `Disk` primary replacement across concurrent directory updates.
    pub(super) disk_primary_lock: Mutex<()>,
    pub(super) web_dir: Option<PathBuf>,
    pub(super) security: ServerSecurityConfig,
}

/// Where a request said it belongs. Only a verified credential, signed token, session/flow cookie,
/// deployment binding, or startup-declared webhook may open a secondary organisation; an unverified
/// hint routes only if already open on this replica and otherwise falls back to the primary
/// router without touching the directory.
pub(super) enum Target {
    Verified(String),
    Hint(String),
}

impl Drop for TenantListener {
    fn drop(&mut self) {
        self.federation.stop_prune_worker();
        crate::store::outbox::OutboxWorker::retire_owned_workers(
            &self.primary.organisation_directory,
            self.primary.org_id(),
        );
        if let Ok(active) = self.active_primary.try_read() {
            active.federation.stop_prune_worker();
            crate::store::outbox::OutboxWorker::retire_owned_workers(
                &active.app.organisation_directory,
                active.app.org_id(),
            );
        }
    }
}

#[cfg(test)]
pub(crate) struct TenantListenerHandle(Arc<TenantListener>);

#[cfg(test)]
impl TenantListenerHandle {
    pub(crate) async fn active_federation_prune_active(&self) -> bool {
        self.0
            .active_primary
            .read()
            .await
            .federation
            .is_prune_worker_active()
    }

    pub(crate) async fn active_runtime_for_test(
        &self,
    ) -> (AppState, Option<Arc<Bff>>, FederationState) {
        let active = self.0.active_primary.read().await;
        (
            active.app.clone(),
            active.bff.clone(),
            active.federation.clone(),
        )
    }

    pub(crate) async fn insert_secondary_for_test(
        &self,
        id: OrgId,
        app: AppState,
        org_bff: Option<Arc<Bff>>,
        router: Router,
    ) {
        if let Ok(mut apps) = self.0.other_apps.lock() {
            apps.insert(id.clone(), app);
        }
        if let Some(org_bff) = org_bff {
            self.0.other_bffs.lock().await.insert(id.clone(), org_bff);
        }
        self.0.others.lock().await.insert(id, router);
    }
}

pub(crate) fn try_build_tenant_listener(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> Result<Router, RouteTableError> {
    try_build_tenant_listener_with_state(primary, web_dir, security, federation)
        .map(|(_, router)| router)
}

#[cfg(test)]
pub(crate) fn build_tenant_listener(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> Router {
    try_build_tenant_listener(primary, web_dir, security, federation)
        .unwrap_or_else(crate::http_routes::fail_closed_router)
}

#[cfg(test)]
pub(super) fn build_tenant_listener_with_state(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> (Arc<TenantListener>, Router) {
    try_build_tenant_listener_with_state(primary, web_dir, security, federation)
        .expect("tenant listener router")
}

#[cfg(test)]
pub(crate) fn build_tenant_listener_for_test(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> (TenantListenerHandle, Router) {
    let (listener, router) =
        try_build_tenant_listener_with_state(primary, web_dir, security, federation)
            .expect("tenant listener router");
    (TenantListenerHandle(listener), router)
}

pub(super) fn try_build_tenant_listener_with_state(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> Result<(Arc<TenantListener>, Router), RouteTableError> {
    let live = LiveAppState::from_app(&primary);
    let other_apps = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    if let Ok(mut guard) = primary.operator_plane.tenant_apps.lock() {
        *guard = Arc::downgrade(&other_apps);
    }
    primary.operator_plane.attach_tenant_port(Arc::new(
        crate::store::organisation_purge::TenantMaintenance::from_app(&primary),
    ));
    let primary_bff = security.bff.clone();
    let primary_router = try_build_console_router_with_federation(
        primary.clone(),
        web_dir.clone(),
        security.clone(),
        federation.clone(),
    )?;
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
        federation: federation.clone(),
    });
    let listener = Arc::new(TenantListener {
        primary,
        live,
        primary_bff,
        federation,
        active_primary,
        others,
        other_apps,
        lru_order: Mutex::new(VecDeque::new()),
        other_bffs: Mutex::new(BTreeMap::new()),
        federations: Mutex::new(fed_map),
        deployment_orgs: Mutex::new(deployment_map),
        declared_webhook_orgs,
        webhook_orgs: Mutex::new(webhook_map),
        opening: Mutex::new(BTreeMap::new()),
        org_epochs: Mutex::new(BTreeMap::new()),
        disk_primary_lock: Mutex::new(()),
        web_dir,
        security,
    });
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(TenantListener::reconcile_forever(Arc::downgrade(&listener)));
    }
    let router = Router::new()
        .fallback(dispatch)
        .with_state(listener.clone());
    Ok((listener, router))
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

pub(super) async fn dispatch(
    State(listener): State<Arc<TenantListener>>,
    mut request: Request,
) -> Response {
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
        resolve_device_org(&listener, &request, &path)
    } else if let Some(ticket) = live_ticket(&request) {
        ticket
            .split_once('.')
            .and_then(|(id, _)| OrgId::new(id).ok())
            .map(|id| Target::Hint(id.to_string()))
    } else if let Some(instance) = adapter_instance_id(&path) {
        match listener.declared_webhook_orgs.get(&instance) {
            Some(Some(id)) => Some(Target::Verified(id.to_string())),
            Some(None) => return unrouted_webhook_response(&request),
            None => match listener.webhook_orgs.lock().await.get(&instance).cloned() {
                Some(Some(id)) => Some(Target::Hint(id.to_string())),
                Some(None) => return unrouted_webhook_response(&request),
                None => {
                    explicit_org_hint(request.headers(), request.uri().query()).map(Target::Hint)
                }
            },
        }
    } else if is_federation_route(&path) {
        if Some(path.as_str()) == try_path_for("federation.oauth_token").ok()
            || Some(path.as_str()) == try_path_for("federation.oauth_device_authorization").ok()
        {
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

pub(super) fn resolve_credential_org(
    listener: &TenantListener,
    request: &Request,
    path: &str,
    default_org: &OrgId,
) -> Option<String> {
    let headers = request.headers();
    if path == ENROLMENT_VERIFY_PATH && headers.contains_key(ENROLMENT_CREDENTIAL_HEADER) {
        return resolve_enrolment_token_org(listener, headers, ENROLMENT_CREDENTIAL_HEADER);
    }
    if matches!(path, ENROL_DEVICE_PATH | DEVICE_CHECKIN | DEVICE_INGEST)
        && headers.contains_key(ENROLL_HEADER)
    {
        if let Some(ctx) =
            resolve_enrolment_principal(&listener.security, headers, default_org, path)
        {
            return Some(ctx.tenant_id);
        }
        if path == ENROL_DEVICE_PATH {
            return resolve_enrolment_token_org(listener, headers, ENROLL_HEADER);
        }
        return None;
    }
    let token = bearer_token(headers)?;
    if let Some(ctx) = resolve_console_principal(&listener.security, token, headers, default_org) {
        return Some(ctx.tenant_id);
    }
    resolve_operator_jwt_org(listener, token)
}

pub(super) fn resolve_device_org(
    listener: &TenantListener,
    request: &Request,
    path: &str,
) -> Option<Target> {
    if path != ENROL_DEVICE_PATH
        && let Some(verified) = verify_enrolled_device_request(listener, request)
    {
        return Some(Target::Verified(verified));
    }
    explicit_org_hint(request.headers(), None).map(Target::Hint)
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

fn unrouted_webhook_response(request: &Request) -> Response {
    use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
    let err = ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: grdr_model::error::CODE_NOT_FOUND.into(),
        reason: "WEBHOOK_NOT_FOUND".into(),
        class: grdr_proto::common::ErrorClass::NotFound,
        message: "Webhook instance is not routed.".into(),
        fix: "Assign a unique instance id to each organisation.".into(),
        metadata: BTreeMap::new(),
    });
    encode_connect_error(
        WireEncoding::Json,
        &extract_request_id(request.headers()),
        &err,
    )
}

#[derive(Default)]
struct FederationBodyHints {
    device_code: Option<String>,
    subject_token: Option<String>,
    org_id: Option<String>,
}

fn parse_federation_body_hints(headers: &HeaderMap, bytes: &[u8]) -> Option<FederationBodyHints> {
    let media_type = single_header(headers, axum::http::header::CONTENT_TYPE.as_str())
        .and_then(|raw| raw.split(';').next())
        .map(str::trim);
    if media_type.is_some_and(|mt| mt.eq_ignore_ascii_case("application/x-www-form-urlencoded")) {
        let mut hints = FederationBodyHints::default();
        for (key, value) in url::form_urlencoded::parse(bytes) {
            match key.as_ref() {
                "device_code" if hints.device_code.is_none() => {
                    hints.device_code = Some(value.into_owned());
                }
                "subject_token" if hints.subject_token.is_none() => {
                    hints.subject_token = Some(value.into_owned());
                }
                "org_id" | "organisation_id" if hints.org_id.is_none() => {
                    hints.org_id = Some(value.into_owned());
                }
                _ => {}
            }
        }
        return Some(hints);
    }
    let val = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    Some(FederationBodyHints {
        device_code: val
            .get("device_code")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned),
        subject_token: val
            .get("subject_token")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned),
        org_id: val
            .get("org_id")
            .or_else(|| val.get("organisation_id"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned),
    })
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
    if let Some(hints) = parse_federation_body_hints(&parts.headers, &bytes) {
        if let Some(device_code) = hints.device_code.as_deref() {
            let now_sec = Timestamp::now().as_second();
            let fed_entries: Vec<(OrgId, FederationState)> = listener
                .federations
                .lock()
                .await
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (org, fed) in fed_entries {
                if matches!(
                    federation::has_live_device_code(&fed, device_code, now_sec),
                    Ok(true)
                ) {
                    resolved = Some(Target::Verified(org.to_string()));
                    break;
                }
            }
            if resolved.is_none()
                && let Some(dep_id) = federation::device_code_deployment_id(device_code)
                && let Ok(Some(org)) = listener.primary.operator_plane.device_code_organisation(
                    device_code,
                    dep_id,
                    now_sec,
                )
            {
                resolved = Some(Target::Verified(org.to_string()));
            }
        }
        if resolved.is_none()
            && let Some(subject_token) = hints.subject_token.as_deref()
            && let Some(org) = resolve_operator_jwt_org(listener, subject_token)
        {
            resolved = Some(Target::Verified(org));
        }
        if resolved.is_none() {
            resolved = hints
                .org_id
                .as_deref()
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
        ENROL_DEVICE_PATH
            | CHECKIN_PATH
            | INGEST_PATH
            | REPORT_UPDATE_PATH
            | PENDING_COMMANDS_PATH
            | ROTATE_DEVICE_KEY_PATH
            | REST_INGEST_PATH
    )
}

fn is_federation_route(path: &str) -> bool {
    let Ok(manifest) = validate_boot_routes() else {
        return false;
    };
    manifest.routes().iter().any(|spec| {
        (spec.owner == OwnerModule::Federation || spec.id == "mcp.protected_resource_metadata")
            && route_params(&spec.path, path).is_some()
    })
}

/// The `{instance}` of a vendor route, which the instance's declaring organisation serves.
fn adapter_instance_id(path: &str) -> Option<String> {
    let manifest = validate_boot_routes().ok()?;
    manifest
        .routes()
        .iter()
        .filter(|spec| matches!(spec.owner, OwnerModule::Vpa | OwnerModule::Chat))
        .find_map(|spec| {
            route_params(&spec.path, path)?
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
