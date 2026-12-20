// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds the `/v1` routes from the endpoint manifest. Each manifest entry names its handler
//! (`handler`, else its `operation_id`); an entry without a handler is a startup-visible error,
//! so the manifest and the router cannot drift.

use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, patch, post, put};
use serde_json::json;

use crate::store::AppState;

use super::super::gitops::{self, operator as gitops_operator};
use super::endpoints::{EndpointMethod, EndpointPlane, EndpointSpec, rest_endpoints};
use super::{
    collections, collections_ops, guard, openapi, policy_rest, response_rest, webhook_handlers,
};

pub(crate) fn mount_plane(plane: EndpointPlane) -> Router<AppState> {
    let endpoints = match rest_endpoints() {
        Ok(endpoints) => endpoints,
        Err(err) => return fail_closed(err.to_string()),
    };
    let mut router = Router::new();
    let mut mounted: Vec<(String, EndpointMethod)> = Vec::new();
    for endpoint in endpoints.iter().filter(|e| e.has_plane(plane)) {
        let route = endpoint.route_path().to_owned();
        if mounted.contains(&(route.clone(), endpoint.method)) {
            continue;
        }
        let Some(handler) = handler_for(endpoint, plane) else {
            return fail_closed(format!(
                "GRDR-API-0099: no handler registered for `{}`",
                endpoint.handler_id()
            ));
        };
        router = router.route(&route, handler);
        mounted.push((route, endpoint.method));
    }
    router
}

/// Mounts only the registered routes for `plane` pointing to `handler` so unmatched paths fall
/// through to 404 before auth middleware or live state resolution run.
pub(crate) fn mount_plane_dispatcher<S, H, T>(plane: EndpointPlane, handler: H) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    H: axum::handler::Handler<T, S> + Clone,
    T: 'static,
{
    let endpoints = match rest_endpoints() {
        Ok(endpoints) => endpoints,
        Err(err) => return fail_closed(err.to_string()),
    };
    let mut router = Router::new();
    let mut mounted: Vec<(String, EndpointMethod)> = Vec::new();
    for endpoint in endpoints.iter().filter(|e| e.has_plane(plane)) {
        let route = endpoint.route_path().to_owned();
        if mounted.contains(&(route.clone(), endpoint.method)) {
            continue;
        }
        let method_router = match endpoint.method {
            EndpointMethod::Get => get(handler.clone()),
            EndpointMethod::Post => post(handler.clone()),
            EndpointMethod::Put => put(handler.clone()),
            EndpointMethod::Patch => patch(handler.clone()),
            EndpointMethod::Delete => delete(handler.clone()),
        };
        router = router.route(&route, method_router);
        mounted.push((route, endpoint.method));
    }
    router
}

fn fail_closed<S: Clone + Send + Sync + 'static>(message: String) -> Router<S> {
    Router::new().fallback(move || {
        let body = json!({ "code": "internal", "reason": "ENDPOINT_TABLE_INVALID", "message": message });
        async move { (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(body)).into_response() as Response }
    })
}

fn handler_for(endpoint: &EndpointSpec, plane: EndpointPlane) -> Option<MethodRouter<AppState>> {
    Some(match (endpoint.handler_id(), plane) {
        ("get_openapi", _) => get(openapi::get_openapi_json),
        ("get_health", _) => get(collections::get_health),
        ("get_overview", _) => get(collections::get_overview),
        ("guard", _) => post(guard::post_guard),
        ("issue_step_up_challenge", EndpointPlane::Operator) => {
            post(crate::step_up::post_operator_step_up_challenge)
        }
        ("issue_step_up_challenge", _) => post(crate::step_up::post_step_up_challenge),
        ("ingest", _) => post(guard::post_ingest),
        ("list_devices", _) => get(collections::list_devices),
        ("list_agents", _) => get(collections::list_agents),
        ("list_mcp_servers", _) => get(collections::list_mcp_servers),
        ("list_artifacts", _) => get(collections::list_artifacts),
        ("list_sessions", _) => get(collections::list_sessions),
        ("get_session", _) => get(collections::get_session),
        ("list_findings", _) => get(collections_ops::list_findings),
        ("update_finding", _) => patch(response_rest::update_finding),
        ("list_incidents", _) => get(collections_ops::list_incidents),
        ("list_approvals", _) => get(collections_ops::list_approvals),
        ("approval_action", _) => post(response_rest::decide_approval),
        ("get_kill_switch", _) => get(response_rest::get_kill_switch),
        ("put_kill_switch", _) => put(response_rest::put_kill_switch),
        ("list_audit_events", _) => get(collections_ops::list_audit_events),
        ("list_users", _) => get(collections_ops::list_users),
        ("list_packs", _) => get(policy_rest::list_packs),
        ("list_browser_policies", _) => get(policy_rest::list_browser_policies),
        ("update_browser_policy", _) => put(policy_rest::update_browser_policy),
        ("create_rule", _) => post(policy_rest::create_rule),
        ("update_rule", _) => patch(policy_rest::update_rule),
        ("delete_rule", _) => delete(policy_rest::delete_rule),
        ("rule_action", _) => post(policy_rest::rule_action),
        ("list_integrations", _) => get(response_rest::list_integrations),
        ("list_deployment_keys", _) => get(response_rest::list_deployment_keys),
        ("get_deployment_key", _) => get(response_rest::get_deployment_key),
        ("create_deployment_key", _) => post(response_rest::create_deployment_key),
        ("delete_deployment_key", _) => delete(response_rest::delete_deployment_key),
        ("get_operation", _) => get(response_rest::get_operation),
        ("operation_action", _) => post(response_rest::operation_action),
        ("list_webhook_endpoints", _) => get(webhook_handlers::list_endpoints),
        ("create_webhook_endpoint", _) => post(webhook_handlers::create_endpoint),
        ("get_webhook_endpoint", _) => get(webhook_handlers::get_endpoint),
        ("update_webhook_endpoint", _) => patch(webhook_handlers::update_endpoint),
        ("delete_webhook_endpoint", _) => delete(webhook_handlers::delete_endpoint),
        ("webhook_action", _) => post(webhook_handlers::dispatch_endpoint_action),
        ("list_change_feed", _) => get(webhook_handlers::get_change_feed),
        ("list_policy_changes", _) => get(gitops::list_changes),
        ("create_policy_change", _) => post(gitops::create_change),
        ("get_policy_change", _) => get(gitops::get_change),
        ("policy_change_action", _) => post(gitops::dispatch_change_action),
        ("get_gitops_binding", _) => get(gitops::get_binding),
        ("get_operator_gitops_binding", _) => get(gitops_operator::get_binding),
        ("get_gitops_bundle", _) => get(gitops::export_bundle),
        ("upsert_gitops_binding", _) => put(gitops_operator::upsert_binding),
        ("reconcile_gitops_binding", _) => post(gitops_operator::reconcile_bundle),
        ("request_edit_anyway", _) => post(gitops_operator::request_edit_anyway),
        ("request_binding_change", _) => post(gitops_operator::request_binding_change),
        ("gitops_operation_action", _) => post(gitops_operator::gitops_operation_action),
        _ => return None,
    })
}
