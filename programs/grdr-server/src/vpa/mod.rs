// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod anthropic;
mod callout;
mod copilot;
mod declared;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use grdr_integrations::IntegrationError;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_ports::OrgId;

pub(crate) use declared::{VpaInstance, VpaVendor};
pub use declared::{VpaInstanceSpec, declared_instances};

use crate::auth::CONSOLE_TENANT_ID;
use crate::store::AppState;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::tuning::tuning;

/// The vendor hook instances this server answers for, set once at startup.
#[derive(Default)]
pub struct VpaHooks {
    instances: OnceLock<BTreeMap<String, Arc<VpaInstance>>>,
}

/// A call the handler turns away, with the status it answers.
pub(super) struct Refusal(pub(super) StatusCode);

/// What the handlers need to answer for one instance.
pub(super) struct Context {
    pub(super) instance: Arc<VpaInstance>,
    pub(super) worker: Arc<OutboxWorker>,
    pub(super) org: OrgId,
}

impl VpaHooks {
    pub(crate) fn load(&self, specs: Vec<VpaInstanceSpec>) -> Result<usize, CodedError> {
        let limits = &tuning()?.integrations;
        let count = specs.len();
        let instances = specs
            .into_iter()
            .map(|spec| {
                (
                    spec.instance_id.clone(),
                    Arc::new(spec.into_instance(limits)),
                )
            })
            .collect();
        self.instances.set(instances).map_err(|_| {
            CodedError::new(
                CODE_INVALID_INPUT,
                "The VPA instances were already loaded.",
                "Load them once at startup.",
            )
        })?;
        Ok(count)
    }

    pub(crate) fn instance(&self, id: &str) -> Option<Arc<VpaInstance>> {
        self.instances.get().and_then(|m| m.get(id).cloned())
    }
}

impl AppState {
    /// Starts answering the vendor hooks named by the operator's VPA instances file, if any.
    pub fn start_vpa_hooks(&self) -> Result<usize, CodedError> {
        self.vpa.load(declared_instances()?)
    }
}

impl Context {
    pub(super) fn open(state: &AppState, instance_id: &str) -> Result<Self, Refusal> {
        let instance = state
            .vpa
            .instance(instance_id)
            .ok_or(Refusal(StatusCode::NOT_FOUND))?;
        let worker = OutboxWorker::for_app_state(state).map_err(internal)?;
        let org = resolve_org_id(CONSOLE_TENANT_ID).map_err(internal)?;
        Ok(Self {
            instance,
            worker,
            org,
        })
    }
}

/// The routes vendors call. They carry no console token: each call proves itself with the
/// vendor's own signature or token, which the handler checks before acting on the body.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/adapters/anthropic/inference-hooks/{instance}",
            post(anthropic::inference_hook),
        )
        .route(
            "/v1/adapters/copilot-studio/{instance}/validate",
            post(copilot::validate),
        )
        .route(
            "/v1/adapters/copilot-studio/{instance}/analyze-tool-execution",
            post(copilot::analyze),
        )
}

/// A caller that fails its signature or token gets nothing it can use to probe the check.
pub(super) fn rejection(err: &IntegrationError) -> Refusal {
    match err {
        IntegrationError::EgressDenied(_) | IntegrationError::MalformedPayload(_) => {
            tracing::warn!(error = %err, "vendor hook call rejected");
            Refusal(StatusCode::UNAUTHORIZED)
        }
        _ => {
            tracing::error!(error = %err, "vendor hook call failed");
            Refusal(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

pub(super) fn internal(err: CodedError) -> Refusal {
    tracing::error!(code = %err.code, "vendor hook call failed");
    Refusal(StatusCode::SERVICE_UNAVAILABLE)
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        self.0.into_response()
    }
}
