// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::response::Response;
use grdr_ports::OrgId;
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use crate::auth::{
    AuthPlane, DEVICE_CHECKIN, DEVICE_INGEST, ENROLL_HEADER, ServerSecurityConfig, bearer_token,
    live_ticket,
};
use crate::auth_principals::{resolve_console_principal, resolve_enrolment_principal};
use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::federation::FederationState;
use crate::routes::build_console_router_with_federation;
use crate::rpc::permission_denied_err;
use crate::store::AppState;
use crate::store::organisation::OrganisationState;

struct TenantListener {
    primary: AppState,
    primary_router: Router,
    federation: FederationState,
    others: Arc<Mutex<BTreeMap<OrgId, Router>>>,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
}

pub(crate) fn build_tenant_listener(
    primary: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    federation: FederationState,
) -> Router {
    let primary_router = build_console_router_with_federation(
        primary.clone(),
        web_dir.clone(),
        security.clone(),
        federation.clone(),
    );
    let others = primary.tenant_routers.clone();
    Router::new()
        .fallback(dispatch)
        .with_state(Arc::new(TenantListener {
            primary,
            primary_router,
            federation,
            others,
            web_dir,
            security,
        }))
}

async fn dispatch(State(listener): State<Arc<TenantListener>>, request: Request) -> Response {
    let default_org = listener.primary.org_id();
    let headers = request.headers();
    let path = request.uri().path();
    let credential =
        if matches!(path, DEVICE_CHECKIN | DEVICE_INGEST) && headers.contains_key(ENROLL_HEADER) {
            resolve_enrolment_principal(&listener.security, headers, default_org, path)
        } else {
            bearer_token(headers).and_then(|token| {
                resolve_console_principal(&listener.security, token, headers, default_org)
            })
        };
    let id = credential.map(|ctx| ctx.tenant_id);
    let router = match id {
        Some(id) if id != default_org.as_str() => listener.for_credential(id).await,
        _ => {
            let ticket_router = if let Some(ticket) = live_ticket(&request)
                && let Some((id, _)) = ticket.split_once('.')
                && let Ok(id) = OrgId::new(id)
            {
                listener.others.lock().await.get(&id).cloned()
            } else {
                None
            };
            Ok(ticket_router.unwrap_or_else(|| listener.primary_router.clone()))
        }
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

impl TenantListener {
    async fn for_credential(&self, id: String) -> Result<Router, ApiError> {
        let id = OrgId::new(id).map_err(|_| denied())?;
        let mut others = self.others.lock().await;
        let record = self
            .primary
            .organisation_directory
            .get(&id)?
            .ok_or_else(denied)?;
        if !matches!(
            record.state,
            OrganisationState::Active | OrganisationState::Suspended | OrganisationState::Deleting
        ) {
            others.remove(&id);
            return Err(denied());
        }
        if let Some(router) = others.get(&id) {
            return Ok(router.clone());
        }
        let backend = self.primary.backend.for_organisation(&id)?;
        let app = AppState::open_organisation_with_boot_trust(
            backend,
            record,
            self.primary.organisation_directory.clone(),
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
        let federation = self.federation.for_organisation(app.clone()).await?;
        app.start_outbox_delivery().await?;
        let mut security = self.security.clone();
        security.api_token = None;
        security.console_launch = None;
        security.enroll_token = None;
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
}

fn denied() -> ApiError {
    permission_denied_err(
        "The organisation is unavailable to this credential.",
        "Use a credential for an active organisation.",
    )
}
