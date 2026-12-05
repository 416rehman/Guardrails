// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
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
    AuthPlane, DEVICE_CHECKIN, DEVICE_INGEST, ENROLL_HEADER, ServerSecurityConfig, bearer_token,
    live_ticket, single_header,
};
use crate::auth_principals::{resolve_console_principal, resolve_enrolment_principal};
use crate::bff::Bff;
use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::federation::FederationState;
use crate::fleet_reply::load_or_create_deployment_id;
use crate::routes::build_console_router_with_federation;
use crate::rpc::permission_denied_err;
use crate::store::AppState;
use crate::store::profile::{StorageBackend, organisation_state_dir};

const REST_INGEST_PATH: &str = "/v1/ingest";

struct TenantListener {
    primary: AppState,
    primary_router: Router,
    primary_bff: Option<Arc<Bff>>,
    federation: FederationState,
    others: Arc<Mutex<BTreeMap<OrgId, Router>>>,
    other_bffs: Arc<Mutex<BTreeMap<OrgId, Arc<Bff>>>>,
    federations: Arc<Mutex<BTreeMap<OrgId, FederationState>>>,
    deployment_orgs: Arc<Mutex<BTreeMap<String, OrgId>>>,
    webhook_orgs: Arc<Mutex<BTreeMap<String, OrgId>>>,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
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
    if let Ok(vpa) = crate::vpa::declared_instance_orgs() {
        webhook_map.extend(vpa);
    }
    if let Ok(chat) = crate::chat::declared_chat_instance_orgs() {
        webhook_map.extend(chat);
    }
    let mut fed_map = BTreeMap::new();
    fed_map.insert(primary.org_id().clone(), federation.clone());

    Router::new()
        .fallback(dispatch)
        .with_state(Arc::new(TenantListener {
            primary,
            primary_router,
            primary_bff,
            federation,
            others,
            other_bffs: Arc::new(Mutex::new(BTreeMap::new())),
            federations: Arc::new(Mutex::new(fed_map)),
            deployment_orgs: Arc::new(Mutex::new(deployment_map)),
            webhook_orgs: Arc::new(Mutex::new(webhook_map)),
            web_dir,
            security,
        }))
}

async fn dispatch(State(listener): State<Arc<TenantListener>>, mut request: Request) -> Response {
    let default_org = listener.primary.org_id().clone();
    let path = request.uri().path().to_owned();

    let resolved_id =
        if let Some(id) = resolve_credential_org(&listener, &request, &path, &default_org) {
            Some(id)
        } else if is_device_route(&path) {
            resolve_device_org(&listener, request.headers()).await
        } else if let Some(ticket) = live_ticket(&request) {
            ticket
                .split_once('.')
                .and_then(|(id, _)| OrgId::new(id).ok())
                .map(|id| id.to_string())
        } else if let Some(id) =
            resolve_bff_org(&listener, request.headers(), request.uri().query()).await
        {
            Some(id)
        } else if let Some(instance) = adapter_instance_id(&path) {
            let found = listener.webhook_orgs.lock().await.get(&instance).cloned();
            found
                .map(|id| id.to_string())
                .or_else(|| explicit_org_hint(request.headers(), request.uri().query()))
        } else if is_federation_route(&path) {
            match explicit_org_hint(request.headers(), request.uri().query()) {
                Some(id) => Some(id),
                None if matches!(
                    path.as_str(),
                    "/oauth2/token" | "/oauth2/device_authorization"
                ) =>
                {
                    let (req, body_org) = resolve_federation_body_org(&listener, request).await;
                    request = req;
                    body_org
                }
                None => None,
            }
        } else {
            None
        };

    let router = match resolved_id {
        Some(id) if id != default_org.as_str() => listener.for_credential(id).await,
        _ => Ok(listener.primary_router.clone()),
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
    {
        if let Some(org) = listener.deployment_orgs.lock().await.get(&dep_id).cloned() {
            return Some(org.to_string());
        }
        if let Some(org) = discover_org_by_deployment_id(listener, &dep_id).await {
            return Some(org.to_string());
        }
    }
    explicit_org_hint(headers, None)
}

async fn discover_org_by_deployment_id(
    listener: &TenantListener,
    target_dep_id: &str,
) -> Option<OrgId> {
    let root_state_dir = match &listener.primary.operator_plane.backend {
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            state_dir
        }
        _ => return None,
    };
    let orgs = listener.primary.organisation_directory.list().ok()?;
    for org in orgs {
        if !org.has_tenant_data() || &org.id == listener.primary.org_id() {
            continue;
        }
        if let Ok(org_dir) = organisation_state_dir(root_state_dir, &org.id)
            && org_dir.join("deployment.id").is_file()
            && let Ok(dep_id) = load_or_create_deployment_id(Some(&org_dir))
            && dep_id == target_dep_id
        {
            listener
                .deployment_orgs
                .lock()
                .await
                .insert(dep_id, org.id.clone());
            return Some(org.id);
        }
    }
    None
}

async fn resolve_bff_org(
    listener: &TenantListener,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Option<String> {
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
    explicit_org_hint(headers, query)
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
    path.starts_with("/.well-known/")
        || path.starts_with("/oauth2/")
        || path.starts_with("/scim/")
        || path.starts_with("/ssf/")
        || path == "/clients/mcp-broker"
        || path == "/access/v1/evaluation"
}

fn adapter_instance_id(path: &str) -> Option<String> {
    if let Some(rest) = path.strip_prefix("/v1/adapters/anthropic/inference-hooks/") {
        return rest
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }
    if let Some(rest) = path.strip_prefix("/v1/adapters/copilot-studio/") {
        return rest
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }
    if let Some(rest) = path.strip_prefix("/v1/adapters/chat/") {
        return rest
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }
    None
}

impl TenantListener {
    async fn for_credential(&self, id: String) -> Result<Router, ApiError> {
        let id = OrgId::new(id).map_err(|_| denied())?;
        let mut others = self.others.lock().await;
        let record = self
            .primary
            .organisation_directory
            .get(&id)?
            .ok_or_else(denied)?;
        if !record.has_tenant_data() {
            self.evict_secondary(&id, &mut others).await;
            return Err(denied());
        }
        if let Some(router) = others.get(&id) {
            return Ok(router.clone());
        }
        let backend = self.primary.operator_plane.backend.for_organisation(&id)?;
        let app = AppState::open_organisation_with_operator(
            backend,
            record,
            self.primary.organisation_directory.clone(),
            self.primary.operator_plane.clone(),
            false,
            self.primary.boot_ca_pem.as_deref(),
            self.primary
                .boot_bus_credentials
                .as_deref()
                .map(|secret| secret.as_str()),
        )?;
        if let Some(store) = &app.storage {
            self.primary.register_active_storage(&id, store);
        }
        if let Err(err) = app.start_vpa_hooks() {
            tracing::warn!(organisation = %id, code = %err.code, "Inference hooks did not start");
        }
        if let Err(err) = app.start_chat_callbacks() {
            tracing::warn!(organisation = %id, code = %err.code, "Chat callbacks did not start");
        }
        {
            let mut deps = self.deployment_orgs.lock().await;
            deps.insert(app.fleet_replies.deployment_id().to_owned(), id.clone());
        }
        {
            let mut hooks = self.webhook_orgs.lock().await;
            for inst in app.vpa_instance_ids() {
                hooks.insert(inst, id.clone());
            }
            for inst in app.chat_instance_ids() {
                hooks.insert(inst, id.clone());
            }
        }
        let federation = self.federation.for_organisation(app.clone()).await?;
        self.federations
            .lock()
            .await
            .insert(id.clone(), federation.clone());
        app.start_outbox_delivery().await?;
        let mut security = self.security.clone();
        security.api_token = None;
        security.console_launch = None;
        security.enroll_token = None;
        if let Some(base_bff) = self.primary_bff.as_deref()
            && let Ok(org_bff) = Bff::for_organisation(base_bff, app.clone())
        {
            let org_bff = Arc::new(org_bff);
            self.other_bffs
                .lock()
                .await
                .insert(id.clone(), org_bff.clone());
            security.bff = Some(org_bff);
        }
        security
            .principal_tokens
            .retain(|_, p| p.plane == AuthPlane::Operator || p.tenant_id == id.as_str());
        security
            .principal_token_hashes
            .retain(|_, p| p.plane == AuthPlane::Operator || p.tenant_id == id.as_str());
        let router =
            build_console_router_with_federation(app, self.web_dir.clone(), security, federation);
        others.insert(id, router.clone());
        Ok(router)
    }

    async fn evict_secondary(&self, id: &OrgId, others: &mut BTreeMap<OrgId, Router>) {
        others.remove(id);
        self.other_bffs.lock().await.remove(id);
        self.federations.lock().await.remove(id);
        self.deployment_orgs
            .lock()
            .await
            .retain(|_, owner| owner != id);
        self.webhook_orgs
            .lock()
            .await
            .retain(|_, owner| owner != id);
    }
}

fn denied() -> ApiError {
    permission_denied_err(
        "The organisation is unavailable to this credential.",
        "Use a credential for an active organisation.",
    )
}
