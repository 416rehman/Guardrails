// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) mod access;
pub mod activity;
pub mod activity_reads;
mod authorize;
pub(crate) mod contract;
pub mod device_admission;
pub mod device_keys;
mod execute;
pub mod inventory;
pub(crate) mod inventory_checkin;
pub(crate) mod inventory_fleet;
pub mod operations;
pub mod operator;
pub mod operator_audit;
pub mod overview;
mod paging;
pub mod policy;
pub mod policy_org_intel;
pub(crate) mod quota;
pub mod response;
pub mod roles;
pub mod saved_views;
pub mod service_accounts;
pub mod support_access;
#[cfg(test)]
mod support_access_store_tests;
#[cfg(test)]
mod support_access_tests;
pub mod suppressed_addresses;
pub mod suppressions;
pub mod surfaces;
pub mod tenancy;
pub mod tenancy_routes;
pub mod tunables;
pub mod verdict;

use std::future::Future;
use std::pin::Pin;

use axum::RequestExt as _;
use axum::body::Body;
use axum::http::{Request, request::Parts};
use axum::response::Response;
use buffa::{Message, MessageName};
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{ErrorClass, MethodDescriptor, RevisionMeta, find_method};

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::confirm::ConfirmRequestTarget;
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode, WireEncoding, encode_connect_error,
};
use crate::store::AppState;

use authorize::authorize_descriptor;
pub(crate) use authorize::permission_denied_err;
pub use contract::RpcContract;
use execute::{BuffaMsg, Call, ProstMsg, WireRequest, WireResponse};
pub use paging::{
    CollectionPageSpec, PageBinding, PageParams, page_collection_at, page_collection_bound,
    page_collection_ctx, revision_for_ctx,
};
pub(crate) use paging::{check_filter_privacy, privacy_page_binding};

pub(crate) const PUBLIC_HEALTH_PRINCIPAL_ID: &str = "public-health";
const PUBLIC_HEALTH_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth";
/// Every service in the operator proto package is served on the operator plane only (`D-70`).
const OPERATOR_PACKAGE_PREFIX: &str = "grdr.operator.";
pub(crate) const CODE_PERMISSION_DENIED: &str = "GRDR-AUTH-0403";

/// Post-audit work run only after the handler's `AuditClass::SensitiveRead` entry is persisted.
pub(crate) type AuditCommitHook = Pin<Box<dyn Future<Output = Result<(), ApiError>> + Send>>;

/// Handler output with optional customer-organisation attribution and post-audit commit work for
/// grant-scoped operator reads (`AuditClass::SensitiveRead`).
pub(crate) struct AuditedResponse<Resp> {
    pub(crate) response: Resp,
    pub(crate) revision: Option<RevisionMeta>,
    pub(crate) accessed_organisation: Option<String>,
    pub(crate) on_audited: Option<AuditCommitHook>,
}

pub async fn run_rpc<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message
        + MessageName
        + DeserializeOwned
        + Serialize
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    run_rpc_ctx(method_path, state, request, |state, _auth, req| {
        handler(state, req)
    })
    .await
}

/// Runs one Connect RPC through its method descriptor's contract: realm, scope and confirmation,
/// the rate-class quota, the listener's body limit, then for a mutation `If-Match`, dry run and
/// `Idempotency-Key` replay, and for a sensitive read its `audit.access` record.
pub async fn run_rpc_ctx<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message
        + MessageName
        + DeserializeOwned
        + Serialize
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    run_rpc_scoped(method_path, state, request, |state, auth, req| async move {
        let (response, revision) = handler(state, auth, req).await?;
        Ok(AuditedResponse {
            response,
            revision,
            accessed_organisation: None,
            on_audited: None,
        })
    })
    .await
}

/// Runs one Connect RPC like `run_rpc_ctx` while allowing a handler to override the audited
/// customer organisation and defer read-side state commits until access auditing succeeds.
pub(crate) async fn run_rpc_scoped<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message
        + MessageName
        + DeserializeOwned
        + Serialize
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let (parts, body, request_id, encoding) = match parse_rpc_request(request) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };

    let Some(desc) = find_method(method_path) else {
        return encode_connect_error(
            encoding,
            &request_id,
            &ApiError::new(ApiErrorInner {
                code: ConnectCode::Unimplemented,
                grdr_code: CODE_API_INTERNAL.into(),
                reason: "METHOD_UNIMPLEMENTED".into(),
                class: ErrorClass::Internal,
                message: format!("Unknown RPC method {method_path}"),
                fix: "Check generated service path.".into(),
                metadata: std::collections::BTreeMap::new(),
            }),
        );
    };
    serve_descriptor_parts(
        desc,
        state,
        parts,
        body,
        request_id,
        encoding,
        |state, auth, req: BuffaMsg<Req>| async move {
            let audited = handler(state, auth, req.0).await?;
            Ok(AuditedResponse {
                response: BuffaMsg(audited.response),
                revision: audited.revision,
                accessed_organisation: audited.accessed_organisation,
                on_audited: audited.on_audited,
            })
        },
    )
    .await
}

/// Transitional `#938` entrypoint for canonical `prost::Message` fleet RPCs (`ReportUpdate`,
/// `PendingCommands`) while sharing the Connect replay, quota, and audit pipeline.
pub(crate) async fn run_rpc_descriptor_prost<Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: prost::Message
        + DeserializeOwned
        + Serialize
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
    Resp: prost::Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    let (parts, body, request_id, encoding) = match parse_rpc_request(request) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    serve_descriptor_parts(
        desc,
        state,
        parts,
        body,
        request_id,
        encoding,
        |state, auth, req: ProstMsg<Req>| async move {
            let (response, revision) = handler(state, auth, req.0).await?;
            Ok(AuditedResponse {
                response: ProstMsg(response),
                revision,
                accessed_organisation: None,
                on_audited: None,
            })
        },
    )
    .await
}

#[allow(clippy::result_large_err)]
fn parse_rpc_request(
    request: Request<Body>,
) -> Result<(Parts, Body, String, WireEncoding), Response> {
    let (parts, body) = request.with_limited_body().into_parts();
    let request_id = extract_request_id(&parts.headers);
    let encoding = match negotiate_encoding(&parts.method, &parts.headers, &parts.uri) {
        Ok(enc) => enc,
        Err(err) => return Err(encode_connect_error(WireEncoding::Json, &request_id, &err)),
    };
    Ok((parts, body, request_id, encoding))
}

async fn serve_descriptor_parts<Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
    state: AppState,
    parts: Parts,
    body: Body,
    request_id: String,
    encoding: WireEncoding,
    handler: F,
) -> Response
where
    Req: WireRequest,
    Resp: WireResponse,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let method_path = desc.path;

    let public = method_path == PUBLIC_HEALTH_PATH;
    let auth = if public {
        AuthContext {
            principal_id: PUBLIC_HEALTH_PRINCIPAL_ID.into(),
            tenant_id: DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::ServiceAccount,
            roles: Vec::new(),
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::None,
        }
    } else if let Some(ctx) = parts.extensions.get::<AuthContext>().cloned() {
        ctx
    } else if desc.permission == crate::access::perm::POLICY_DRAFT_WRITE {
        return encode_connect_error(
            encoding,
            &request_id,
            &crate::store::policy_ops::policy_subject_required().into(),
        );
    } else {
        return encode_connect_error(
            encoding,
            &request_id,
            &ApiError::unauthenticated(
                "Missing server authentication context.",
                "Authenticate via Bearer token before invoking this RPC.",
            ),
        );
    };

    if desc.permission == crate::access::perm::POLICY_DRAFT_WRITE
        && auth.principal_id.trim().is_empty()
    {
        return encode_connect_error(
            encoding,
            &request_id,
            &crate::store::policy_ops::policy_subject_required().into(),
        );
    }

    if !public && let Err(err) = authorize_descriptor(desc, &auth, &state, &parts.headers) {
        return encode_connect_error(encoding, &request_id, &err);
    }

    let Some(rpc_contract) = parts.extensions.get::<RpcContract>().cloned() else {
        return encode_connect_error(encoding, &request_id, &contract::contract_missing());
    };
    let quota = match rpc_contract.admit(&state.limits, desc, &auth).await {
        Ok(quota) => quota,
        Err(refused) => {
            let response =
                encode_connect_error(encoding, &request_id, &contract::rate_limited(&refused));
            return contract::with_quota(response, Some(&refused), &state.limits);
        }
    };

    let limits = state.limits.clone();
    let call = Call {
        desc,
        auth,
        rpc_contract,
        request_id,
        encoding,
    };
    let response = call.serve(state, parts, body, handler).await;
    contract::with_quota(response, quota.as_ref(), &limits)
}
