// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server's `gateway` target: the decision endpoints other AI gateways call (LiteLLM,
//! agentgateway, Agent Router, Kong). Each adapter's payload shape, fail mode and reply come from
//! the `grdr-gateway` manifest the endpoint proxy also reads; this module proves the caller,
//! scopes the session to the caller's organisation and asks the same evaluator as
//! `VerdictService/Evaluate`.

mod request;
#[cfg(test)]
mod tests;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use grdr_gateway::{GatewayOnFailure, adapter_reply};
use grdr_model::Verdict;

use crate::auth::AuthContext;
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteHandlerTable, RoutePlane, RouteTableError,
    binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::routes::gitops::api_error_json_response;
use crate::store::AppState;

use request::{Refusal, prepare_request};

const LITELLM: &str = "litellm_generic_guardrail";
const AGENTGATEWAY: &str = "agentgateway_ext_mcp";
const AGENT_ROUTER: &str = "agent_router_ext_proc";
const KONG: &str = "kong_ai_proxy";

const HANDLERS: RouteHandlerTable<AppState> = &[
    (LITELLM, || adapter_binding(LITELLM)),
    (AGENTGATEWAY, || adapter_binding(AGENTGATEWAY)),
    (AGENT_ROUTER, || adapter_binding(AGENT_ROUTER)),
    (KONG, || adapter_binding(KONG)),
];

/// The receipt id a gateway reads when the server could not evaluate the call and denied it.
const EVALUATION_FAILED_RECEIPT: &str = "evaluation-failed";
const EVALUATION_FAILED_REASON: &str = "Policy evaluation failed; the action is denied.";

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

/// The adapter routes. The caller mounts them behind the Console bearer layer, so every handler
/// sees an authenticated `AuthContext`.
pub(crate) fn try_routes() -> Result<Router<AppState>, RouteTableError> {
    mount_owner_routes(
        OwnerModule::Gateway,
        ListenerKind::Api,
        RoutePlane::Console,
        |_| true,
        binding_for,
    )
}

fn adapter_binding(adapter_id: &'static str) -> RouteBinding<AppState> {
    RouteBinding::post(
        move |State(state): State<AppState>,
              Extension(auth): Extension<AuthContext>,
              headers: HeaderMap,
              body: Bytes| async move { serve(adapter_id, state, auth, headers, body).await },
    )
}

async fn serve(
    adapter_id: &'static str,
    state: AppState,
    auth: AuthContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = crate::access::require(&state, &auth, crate::access::perm::VERDICT_EVALUATE) {
        return api_error_json_response(&err);
    }
    let request = match prepare_request(adapter_id, &state, &auth, &headers, &body) {
        Ok(request) => request,
        Err(Refusal(err)) => return api_error_json_response(&err),
    };
    let on_failure = request.on_failure;
    let outcome = state
        .evaluate_and_record_for_org(&auth.tenant_id, request.input)
        .await;
    let reply = match outcome {
        Ok(receipt) => {
            state.bump_decision_revisions();
            adapter_reply(
                adapter_id,
                receipt.verdict,
                on_failure,
                false,
                &receipt.reason,
                &receipt.receipt_id,
            )
        }
        Err(err) => {
            tracing::warn!(
                adapter = adapter_id,
                code = %err.code,
                "gateway evaluation failed; the call is denied"
            );
            adapter_reply(
                adapter_id,
                Verdict::Deny,
                GatewayOnFailure::Closed,
                false,
                EVALUATION_FAILED_REASON,
                EVALUATION_FAILED_RECEIPT,
            )
        }
    };
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::FORBIDDEN);
    (status, Json(reply.body)).into_response()
}
