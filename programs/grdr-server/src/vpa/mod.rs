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
use axum::routing::MethodRouter;
use grdr_integrations::IntegrationError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, PolicyPack};
use grdr_ports::OrgId;

pub(crate) use declared::{VpaInstance, VpaVendor};
pub use declared::{VpaInstanceSpec, declared_instances};

use crate::auth::DEFAULT_TENANT;
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteHandlerTable, RoutePlane, binding_from_table,
    ids_from_table, mount_owner_routes,
};
use crate::store::AppState;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::tuning::tuning;

/// The vendor hook instances this server answers for, set once at startup.
pub struct VpaHooks {
    instances: OnceLock<BTreeMap<String, Arc<VpaInstance>>>,
    signed_essentials: PolicyPack,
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
    pub(crate) fn new(signed_essentials: PolicyPack) -> Self {
        Self {
            instances: OnceLock::new(),
            signed_essentials,
        }
    }

    fn evaluation_packs(&self, packs: &[PolicyPack]) -> Vec<PolicyPack> {
        let mut packs = packs.to_vec();
        if let Some(pack) = packs.iter_mut().find(|pack| {
            pack.id == self.signed_essentials.id
                && pack.key_id.is_none()
                && pack.signature.is_none()
        }) {
            // Keep this signature local to vendor hooks. The evaluator checks it against the pack's rules.
            pack.key_id.clone_from(&self.signed_essentials.key_id);
            pack.signature.clone_from(&self.signed_essentials.signature);
        }
        packs
    }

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
    async fn vpa_policy_packs(&self) -> Vec<PolicyPack> {
        self.vpa.evaluation_packs(&self.inner.read().await.packs)
    }

    /// Starts answering the vendor hooks the operator declared.
    pub fn start_vpa_hooks(&self, instances: Vec<VpaInstanceSpec>) -> Result<usize, CodedError> {
        self.vpa.load(instances)
    }
}

impl Context {
    pub(super) fn open(state: &AppState, instance_id: &str) -> Result<Self, Refusal> {
        let instance = state
            .vpa
            .instance(instance_id)
            .ok_or(Refusal(StatusCode::NOT_FOUND))?;
        let worker = OutboxWorker::for_app_state(state).map_err(internal)?;
        let org = resolve_org_id(DEFAULT_TENANT).map_err(internal)?;
        Ok(Self {
            instance,
            worker,
            org,
        })
    }
}

const HANDLERS: RouteHandlerTable<AppState> = &[
    ("anthropic_inference_hook", || {
        RouteBinding::post(anthropic::inference_hook)
    }),
    ("copilot_validate", || RouteBinding::post(copilot::validate)),
    ("copilot_analyze", || RouteBinding::post(copilot::analyze)),
];

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

#[allow(dead_code)]
pub(crate) fn handler_for(id: &str) -> Option<MethodRouter<AppState>> {
    binding_for(id).map(|binding| binding.router)
}

/// The routes vendors call. They carry no console token: each call proves itself with the
/// vendor's own signature or token, which the handler checks before acting on the body.
pub fn routes() -> Router<AppState> {
    mount_owner_routes(
        OwnerModule::Vpa,
        ListenerKind::Api,
        RoutePlane::Console,
        |_| true,
        binding_for,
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
