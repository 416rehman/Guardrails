// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) mod access;
pub mod activity;
mod authorize;
pub(crate) mod contract;
pub mod device_keys;
mod execute;
pub mod inventory;
pub(crate) mod inventory_checkin;
pub mod operations;
pub mod operator;
pub mod operator_audit;
pub mod overview;
pub mod policy;
pub(crate) mod quota;
pub mod response;
pub mod support_access;
#[cfg(test)]
mod support_access_store_tests;
#[cfg(test)]
mod support_access_tests;
pub mod surfaces;
pub mod tenancy;
pub mod verdict;

use std::future::Future;
use std::pin::Pin;

use axum::RequestExt as _;
use axum::body::Body;
use axum::http::Request;
use axum::response::Response;
use jiff::Timestamp;
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{CollectionKind, ErrorClass, RevisionMeta, find_method};

use crate::aip::filter::FilterFieldSpec;
use crate::aip::pagination::{
    KeysetItem, OrderSpec, PageBounds, PageContext, PagedSlice, paginate_keyset,
};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT};
use crate::confirm::ConfirmRequestTarget;
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode, WireEncoding, encode_connect_error,
};
use crate::store::AppState;

use authorize::authorize_descriptor;
pub use contract::RpcContract;
use execute::Call;

pub(crate) const PUBLIC_HEALTH_PRINCIPAL_ID: &str = "public-health";
const PUBLIC_HEALTH_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth";
/// Every service in the operator proto package is served on the operator plane only (`D-70`).
const OPERATOR_PACKAGE_PREFIX: &str = "grdr.operator.";
pub(crate) const CODE_PERMISSION_DENIED: &str = "GRDR-AUTH-0403";

pub struct PageParams<'a> {
    pub page_size: u32,
    pub page_token: &'a str,
    pub filter: &'a str,
    pub order_by: &'a str,
}

pub struct CollectionPageSpec {
    pub collection: CollectionKind,
    pub method: &'static str,
    pub allowed_filters: &'static [FilterFieldSpec],
    pub allowed_sort: &'static [&'static str],
    pub default_order: OrderSpec,
}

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
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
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
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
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
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let (parts, body) = request.with_limited_body().into_parts();
    let request_id = extract_request_id(&parts.headers);
    let encoding = match negotiate_encoding(&parts.method, &parts.headers, &parts.uri) {
        Ok(enc) => enc,
        Err(err) => return encode_connect_error(WireEncoding::Json, &request_id, &err),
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

    let auth = if method_path == PUBLIC_HEALTH_PATH {
        AuthContext {
            principal_id: PUBLIC_HEALTH_PRINCIPAL_ID.into(),
            tenant_id: DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            scopes: vec!["overview:read".into()],
            confirmation: ConfirmAssertion::None,
        }
    } else if let Some(ctx) = parts.extensions.get::<AuthContext>().cloned() {
        ctx
    } else if desc.scope == "policy:write" {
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

    if desc.scope == "policy:write" && auth.principal_id.trim().is_empty() {
        return encode_connect_error(
            encoding,
            &request_id,
            &crate::store::policy_ops::policy_subject_required().into(),
        );
    }

    if let Err(err) = authorize_descriptor(desc, &auth, &parts.headers) {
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

pub fn page_collection_ctx<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
) -> Result<(PagedSlice<T>, RevisionMeta), ApiError> {
    let hwm = state.revisions.current(spec.collection);
    let digest_seed = format!(
        "ps={}&pt={}&f={}&o={}",
        params.page_size, params.page_token, params.filter, params.order_by
    );
    let collection = spec.collection;
    let paged = page_collection_at(state, auth, hwm, items, params, spec)?;
    let rev = revision_for_ctx(state, auth, collection, &digest_seed);
    Ok((paged, rev))
}

/// Pages a collection whose revision the caller keeps itself, at high-water mark `hwm`.
pub fn page_collection_at<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    hwm: u64,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
) -> Result<PagedSlice<T>, ApiError> {
    let ctx = PageContext {
        tenant: auth.tenant_id.as_str(),
        principal: auth.principal_id.as_str(),
        method: spec.method,
        page_size: params.page_size,
        page_bounds: PageBounds::from_limits(&state.limits.server.rest),
        page_token: params.page_token,
        filter: params.filter,
        order_by: params.order_by,
        hwm,
        now: Timestamp::now(),
    };
    Ok(paginate_keyset(
        items,
        &ctx,
        &state.page_key,
        spec.allowed_filters,
        spec.allowed_sort,
        spec.default_order,
    )?)
}

pub fn revision_for_ctx(
    state: &AppState,
    auth: &AuthContext,
    collection: CollectionKind,
    seed: &str,
) -> RevisionMeta {
    let write_revision = state
        .write_revision(&auth.tenant_id, collection)
        .unwrap_or_else(|err| {
            // Reading the revision as 0 keeps the etag safe: it can only match a collection
            // that was never written, so a failed read never lets a stale If-Match through.
            tracing::warn!(code = %err.code, "write revision unreadable; etag names revision 0");
            0
        });
    state
        .revisions
        .meta_for(collection, &auth.tenant_id, write_revision, seed)
}
