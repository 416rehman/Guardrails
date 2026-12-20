// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderName, header};
use axum::response::{IntoResponse, Response};
use grdr_agents::{
    AgentCatalogue, ManagedHookOs, MdmTemplateFormat, VendorFailClosedGate,
    compile_managed_hook_policy, render_mdm_hook, validate_managed_hook_executable,
};
use grdr_core::policy::{CompiledRuleMeta, essentials_pack};
use grdr_model::error::CODE_NOT_FOUND;
use grdr_model::{KillSwitchState, PolicyPack};
use grdr_proto::common::ErrorClass;
use serde::Deserialize;

use super::authz::{RestPolicy, authorize_rest};
use crate::auth::AuthContext;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode,
};
use crate::routes::gitops::api_error_json_response;
use crate::store::AppState;

const X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");

static EMBEDDED_CATALOGUE: OnceLock<Result<AgentCatalogue, String>> = OnceLock::new();
static COMPILED_POLICY_CACHE: OnceLock<Mutex<Option<CachedManagedPolicy>>> = OnceLock::new();

#[derive(Deserialize)]
pub(super) struct ManagedHookQuery {
    os: ManagedHookOs,
    format: MdmTemplateFormat,
    executable: String,
}

struct CachedManagedPolicy {
    packs: Arc<Vec<PolicyPack>>,
    is_default_essentials: bool,
    kill_switch: KillSwitchState,
    rules: Arc<Vec<CompiledRuleMeta>>,
}

pub(super) async fn render(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Query(query): Query<ManagedHookQuery>,
) -> Response {
    if let Err(error) = authorize_rest(&auth, RestPolicy::READ) {
        return api_error_json_response(&error);
    }
    if let Err(error) = validate_managed_hook_executable(&query.executable, query.os) {
        return api_error_json_response(&ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_ARGUMENT",
            error.message,
            error.next_step,
        ));
    }

    let catalogue = match embedded_catalogue() {
        Ok(cat) => cat,
        Err(message) => {
            return api_error_json_response(&internal_error(message));
        }
    };
    if catalogue.resolve(&id).is_none() {
        return api_error_json_response(&not_found_error(&id));
    }

    let (packs, rules) = match cached_compiled_policy(&state).await {
        Ok(pair) => pair,
        Err(error) => return api_error_json_response(&error),
    };

    let os = query.os;
    let format = query.format;
    let executable = query.executable;
    let agent_id = id.clone();
    let rendered = tokio::task::spawn_blocking(move || {
        let Some(manifest) = catalogue.resolve(&agent_id) else {
            return Err(not_found_error(&agent_id));
        };
        render_mdm_hook(
            manifest,
            &executable,
            os,
            format,
            &packs,
            &rules,
            VendorFailClosedGate::DefaultOpen,
        )
        .map_err(|err| {
            ApiError::invalid_argument(
                CODE_API_BAD_REQUEST,
                "INVALID_ARGUMENT",
                err.message,
                err.next_step,
            )
        })
    })
    .await;

    match rendered {
        Ok(Ok(document)) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            document,
        )
            .into_response(),
        Ok(Err(error)) => api_error_json_response(&error),
        Err(_) => {
            api_error_json_response(&internal_error("managed settings rendering worker failed"))
        }
    }
}

fn embedded_catalogue() -> Result<&'static AgentCatalogue, &'static str> {
    EMBEDDED_CATALOGUE
        .get_or_init(|| AgentCatalogue::embedded().map_err(|err| err.message))
        .as_ref()
        .map_err(|_| "embedded agent catalogue could not be loaded")
}

async fn cached_compiled_policy(
    state: &AppState,
) -> Result<(Arc<Vec<PolicyPack>>, Arc<Vec<CompiledRuleMeta>>), ApiError> {
    let cache = COMPILED_POLICY_CACHE.get_or_init(|| Mutex::new(None));
    let (packs_to_compile, is_default_essentials, kill_switch) = {
        let guard = state.inner.read().await;
        if let Ok(slot) = cache.lock()
            && let Some(hit) = slot.as_ref()
            && hit.kill_switch == guard.kill_switch
            && ((!guard.packs.is_empty() && hit.packs.as_slice() == guard.packs.as_slice())
                || (guard.packs.is_empty() && hit.is_default_essentials))
        {
            return Ok((Arc::clone(&hit.packs), Arc::clone(&hit.rules)));
        }
        let is_default = guard.packs.is_empty();
        let effective_packs = if is_default {
            vec![essentials_pack()]
        } else {
            guard.packs.clone()
        };
        (effective_packs, is_default, guard.kill_switch.clone())
    };

    let compiled = tokio::task::spawn_blocking(move || {
        let rules = compile_managed_hook_policy(&packs_to_compile, &kill_switch)
            .map_err(|_| internal_error("active policy packs could not be compiled"))?;
        Ok::<_, ApiError>((Arc::new(packs_to_compile), kill_switch, Arc::new(rules)))
    })
    .await
    .map_err(|_| internal_error("policy compilation worker failed"))??;

    let (packs_arc, kill_switch, rules_arc) = compiled;
    if let Ok(mut slot) = cache.lock() {
        *slot = Some(CachedManagedPolicy {
            packs: Arc::clone(&packs_arc),
            is_default_essentials,
            kill_switch,
            rules: Arc::clone(&rules_arc),
        });
    }
    Ok((packs_arc, rules_arc))
}

fn not_found_error(agent_id: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: CODE_NOT_FOUND.to_owned(),
        reason: "RESOURCE_NOT_FOUND".to_owned(),
        class: ErrorClass::NotFound,
        message: format!("Unknown managed settings target `{agent_id}`."),
        fix: "Specify a catalogued agent identifier.".to_owned(),
        metadata: BTreeMap::new(),
    })
}

fn internal_error(message: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::Internal,
        grdr_code: CODE_API_INTERNAL.to_owned(),
        reason: "INTERNAL".to_owned(),
        class: ErrorClass::Internal,
        message: message.to_owned(),
        fix: "Retry the request or inspect server logs.".to_owned(),
        metadata: BTreeMap::new(),
    })
}
