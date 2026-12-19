// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub mod bearer;
pub mod catalogue;
pub mod policy_parse;
pub mod proposals;
pub mod read_dispatch;
pub mod secrecy;
pub mod tools;

#[cfg(test)]
mod tests;

use axum::Json;
use axum::Router;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{AuthContext, AuthPlane, ServerSecurityConfig};
use crate::federation::FederationState;
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteAuth, RouteBinding, RouteHandlerTable, RoutePlane,
    RouteTableError, binding_from_table, ids_from_table, mount_owner_routes,
    route_table_error_response, try_path_for,
};
use crate::routes::rest::json_scan::{JsonBounds, parse_json_bytes};
use crate::store::AppState;

use super::gitops::{GitopsStore, api_error_json_response};
use super::rest::BrandInfo;
use super::rest::rate_limit::rate_limited_response;
use bearer::{McpAuthState, McpOrigin, McpReadOnly, require_mcp_bearer, unauthorized_challenge};
use catalogue::{SCOPE_MCP_API_READ, SCOPE_MCP_PROPOSE, SCOPE_MCP_READ};
use tools::{
    execute_tool, has_scope, is_proposal_write_tool, list_tools_json, wrap_tool_result_mcp,
};

pub use proposals::McpProposalStore;

pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

const HANDLERS: RouteHandlerTable<AppState> = &[
    ("protected_resource_metadata", || {
        RouteBinding::get(get_protected_resource_metadata)
    }),
    ("register", || {
        RouteBinding::post(reject_dynamic_client_registration)
    }),
    ("rpc", || {
        RouteBinding::post(handle_mcp_rpc)
            .and_get(reject_stateless_stream)
            .and_delete(reject_stateless_stream)
    }),
];

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

pub(crate) fn mcp_path() -> Result<&'static str, RouteTableError> {
    try_path_for("mcp.rpc")
}

pub(crate) fn protected_resource_metadata_path() -> Result<&'static str, RouteTableError> {
    try_path_for("mcp.protected_resource_metadata")
}

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

pub(crate) fn try_mcp_public_router() -> Result<Router<AppState>, RouteTableError> {
    mount_owner_routes(
        OwnerModule::McpServer,
        ListenerKind::Api,
        RoutePlane::Console,
        |spec| spec.auth == RouteAuth::Public,
        binding_for,
    )
}

pub(crate) fn try_mcp_router(
    security: ServerSecurityConfig,
    federation: FederationState,
) -> Result<Router<AppState>, RouteTableError> {
    Ok(mount_owner_routes(
        OwnerModule::McpServer,
        ListenerKind::Api,
        RoutePlane::Console,
        |spec| spec.auth == RouteAuth::Bearer,
        binding_for,
    )?
    .route_layer(middleware::from_fn_with_state(
        McpAuthState {
            security,
            federation,
        },
        require_mcp_bearer,
    )))
}

async fn get_protected_resource_metadata(
    security: Option<Extension<ServerSecurityConfig>>,
    Extension(federation): Extension<FederationState>,
    headers: HeaderMap,
) -> Response {
    let path = match mcp_path() {
        Ok(path) => path,
        Err(err) => return route_table_error_response(&err),
    };
    let brand = BrandInfo::embedded();
    let sec_ref = security.as_ref().map(|Extension(cfg)| cfg);
    let issuer = federation.issuer_url().await;
    let origin = resolve_request_origin(&headers, sec_ref, &issuer);
    Json(json!({
        "resource": format!("{origin}{path}"),
        "authorization_servers": [issuer],
        "resource_name": format!("{} MCP Server", brand.product_name),
        "scopes_supported": [SCOPE_MCP_READ, SCOPE_MCP_PROPOSE, SCOPE_MCP_API_READ],
        "bearer_methods_supported": ["header"],
        "client_metadata_document_supported": true,
        "dynamic_client_registration_supported": false,
        "authorization_grant_types_supported": [
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        ]
    }))
    .into_response()
}

async fn reject_dynamic_client_registration() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "unsupported_grant_type",
            "reason": "DCR_NOT_SUPPORTED",
            "message": "Dynamic Client Registration is disabled; use CIMD or OAuth ID-JAG token exchange."
        })),
    )
        .into_response()
}

async fn reject_stateless_stream() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({
            "error": "stateless_streamable_http",
            "message": "Remote /mcp server is strictly stateless Streamable HTTP POST JSON-RPC; persistent GET/DELETE sessions are unsupported."
        })),
    )
        .into_response()
}

async fn handle_mcp_rpc(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(proposals): Extension<McpProposalStore>,
    Extension(auth): Extension<AuthContext>,
    Extension(McpOrigin(origin)): Extension<McpOrigin>,
    read_only: Option<Extension<McpReadOnly>>,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    if auth.plane != AuthPlane::Console {
        return unauthorized_challenge(
            &origin,
            "Operator plane credentials cannot access /mcp (D-70).",
        );
    }

    if req.jsonrpc != "2.0" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.id,
                "error": { "code": -32600, "message": "jsonrpc must equal 2.0" }
            })),
        )
            .into_response();
    }
    if !has_any_mcp_scope(&auth) {
        let metadata_path = match protected_resource_metadata_path() {
            Ok(path) => path,
            Err(err) => return route_table_error_response(&err),
        };
        let mut resp = (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.id,
                "error": {
                    "code": -32001,
                    "message": "insufficient_scope: caller requires mcp:read, mcp:propose, or mcp:api-read"
                }
            })),
        )
            .into_response();
        let challenge = format!(
            r#"Bearer error="insufficient_scope", scope="mcp:read mcp:propose", resource_metadata="{origin}{metadata_path}""#,
        );
        if let Ok(hv) = HeaderValue::from_str(&challenge) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
        }
        return resp;
    }

    match req.method.as_str() {
        "initialize" => {
            let brand = BrandInfo::embedded();
            let mut resp = Json(json!({
                "jsonrpc": "2.0",
                "id": req.id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": format!("{} MCP Server", brand.short_name),
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": format!("Stateless read and proposal-only {} MCP endpoint. All untrusted fields are wrapped and policy rules/lists/grants remain confidential.", brand.product_name)
                }
            }))
            .into_response();
            if let Ok(hv) = HeaderValue::from_str(MCP_PROTOCOL_VERSION) {
                resp.headers_mut().insert("mcp-protocol-version", hv);
            }
            resp
        }
        "ping" => Json(json!({ "jsonrpc": "2.0", "id": req.id, "result": {} })).into_response(),
        "tools/list" => {
            let tools = list_tools_json(&state, &auth);
            Json(json!({ "jsonrpc": "2.0", "id": req.id, "result": { "tools": tools } }))
                .into_response()
        }
        "resources/list" => {
            Json(json!({ "jsonrpc": "2.0", "id": req.id, "result": { "resources": [] } }))
                .into_response()
        }
        "tools/call" => {
            let Some(name) = req.params.get("name").and_then(Value::as_str) else {
                return Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "error": { "code": -32602, "message": "Missing tool name" }
                }))
                .into_response();
            };
            let is_prop = is_proposal_write_tool(name);
            if is_prop && read_only.is_some() {
                return Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "error": {
                        "code": -32003,
                        "message": "This organisation is read-only in its current state; proposals are refused."
                    }
                }))
                .into_response();
            }
            let quota = proposals.check_tool_quota(&auth, is_prop).await;
            if !quota.allowed {
                let win = if is_prop {
                    i64::try_from(state.limits.server.mcp.propose_window_secs).unwrap_or(i64::MAX)
                } else {
                    i64::try_from(state.limits.server.rest.rate_limit_window_secs)
                        .unwrap_or(i64::MAX)
                };
                return rate_limited_response(&quota, win);
            }

            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match execute_tool(&state, &gitops, &proposals, &auth, name, args).await {
                Ok(data) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": wrap_tool_result_mcp(data),
                }))
                .into_response(),
                Err(err) => {
                    let resp = api_error_json_response(&err);
                    let bounds = JsonBounds::error_body(&state.limits.server.rest);
                    let msg = extract_api_error_message(resp, bounds).await;
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "error": {
                            "code": -32003,
                            "message": msg,
                        }
                    }))
                    .into_response()
                }
            }
        }
        _ => Json(json!({
            "jsonrpc": "2.0",
            "id": req.id,
            "error": { "code": -32601, "message": "Method not found" }
        }))
        .into_response(),
    }
}

pub(crate) fn canonical_mcp_origins(
    security: Option<&ServerSecurityConfig>,
    public_url: &str,
) -> Vec<String> {
    let mut origins = vec![public_url.to_owned()];
    if let Some(sec) = security {
        for raw in &sec.cors_origins {
            if let Some(norm) = normalize_origin(raw)
                && !origins
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&norm))
            {
                origins.push(norm);
            }
        }
    }
    origins
}

fn normalize_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains('#') {
        return None;
    }
    let parsed: axum::http::Uri = trimmed.parse().ok()?;
    let scheme = parsed.scheme_str()?;
    if !matches!(scheme, "https" | "http") {
        return None;
    }
    if parsed.query().is_some() || !matches!(parsed.path(), "" | "/") {
        return None;
    }
    let authority = parsed.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    if scheme == "http" && !matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1") {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

pub(crate) fn resolve_request_origin(
    headers: &HeaderMap,
    security: Option<&ServerSecurityConfig>,
    public_url: &str,
) -> String {
    let allowed = canonical_mcp_origins(security, public_url);
    if let Some(host_hdr) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && let Some(matched) = allowed.iter().find(|origin| {
            origin
                .parse::<axum::http::Uri>()
                .ok()
                .and_then(|u| {
                    u.authority()
                        .map(|a| a.as_str().eq_ignore_ascii_case(host_hdr))
                })
                .unwrap_or(false)
        })
    {
        return matched.clone();
    }
    public_url.to_owned()
}

fn has_any_mcp_scope(auth: &AuthContext) -> bool {
    has_scope(auth, SCOPE_MCP_READ)
        || has_scope(auth, SCOPE_MCP_PROPOSE)
        || has_scope(auth, SCOPE_MCP_API_READ)
}

async fn extract_api_error_message(resp: Response, bounds: JsonBounds) -> String {
    let Ok(bytes) = axum::body::to_bytes(resp.into_body(), bounds.max_bytes).await else {
        return "MCP tool call failed.".into();
    };
    parse_json_bytes(&bytes, bounds)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "MCP tool call failed.".into())
}
