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
pub mod operator_organisation;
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
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::response::Response;
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{ErrorClass, MethodDescriptor, RevisionMeta, find_method};
use grdr_schema::limits::LimitsConfig;

use crate::auth::{AuthContext, AuthPlane};
use crate::confirm::ConfirmRequestTarget;
use crate::connect_codec::extract_request_id;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode, WireEncoding, encode_connect_error,
};
use crate::store::AppState;

pub(crate) use authorize::permission_denied_err;
pub use contract::RpcContract;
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

pub(crate) trait RpcState {
    fn organisation(&self) -> Option<&grdr_ports::OrgId>;
    fn limits(&self) -> &Arc<LimitsConfig>;
    fn role_source(&self) -> &dyn crate::access::RoleSource;
    fn app_state(&self) -> Option<&AppState>;
    fn confirm_kv(&self, plane: AuthPlane) -> &crate::store::kv::DurableKv;
    fn record_access(
        &self,
        read: crate::store::access_audit::AccessRead<'_>,
    ) -> Result<String, grdr_model::CodedError>;
    fn delete_access_record(&self, operator: bool, key: &str)
    -> Result<(), grdr_model::CodedError>;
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

impl RpcState for AppState {
    fn organisation(&self) -> Option<&grdr_ports::OrgId> {
        Some(self.org_id())
    }

    fn limits(&self) -> &Arc<LimitsConfig> {
        &self.limits
    }

    fn role_source(&self) -> &dyn crate::access::RoleSource {
        self
    }

    fn app_state(&self) -> Option<&AppState> {
        Some(self)
    }

    fn confirm_kv(&self, plane: AuthPlane) -> &crate::store::kv::DurableKv {
        match plane {
            AuthPlane::Operator => &self.operator_kv,
            AuthPlane::Console | AuthPlane::Device => &self.kv,
        }
    }

    fn record_access(
        &self,
        read: crate::store::access_audit::AccessRead<'_>,
    ) -> Result<String, grdr_model::CodedError> {
        AppState::record_access(self, read)
    }

    fn delete_access_record(
        &self,
        operator: bool,
        key: &str,
    ) -> Result<(), grdr_model::CodedError> {
        AppState::delete_access_record(self, operator, key)
    }
}

/// Runs one Connect RPC through its method descriptor's contract: realm, scope and confirmation,
/// the rate-class quota, the listener's body limit, then for a mutation `If-Match`, dry run and
/// `Idempotency-Key` replay, and for a sensitive read its `audit.access` record.
pub async fn run_rpc_ctx<S, Req, Resp, F, Fut>(
    method_path: &'static str,
    state: S,
    request: Request<Body>,
    handler: F,
) -> Response
where
    S: RpcState + Clone + Send + Sync + 'static,
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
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
pub(crate) async fn run_rpc_scoped<S, Req, Resp, F, Fut>(
    method_path: &'static str,
    state: S,
    request: Request<Body>,
    handler: F,
) -> Response
where
    S: RpcState + Clone + Send + Sync + 'static,
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let Some(desc) = find_method(method_path) else {
        let request_id = extract_request_id(request.headers());
        return encode_connect_error(
            WireEncoding::Json,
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
    execute::serve_descriptor_request(desc, state, request, handler).await
}

pub async fn run_rpc_descriptor<Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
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
    execute::serve_descriptor_request(desc, state, request, |state, auth, req| async move {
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
