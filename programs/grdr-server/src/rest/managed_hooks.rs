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
use grdr_proto::common::{CollectionKind, ErrorClass};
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
static COMPILED_POLICY_CACHE: OnceLock<Mutex<ManagedPolicyCache>> = OnceLock::new();

#[derive(Deserialize)]
pub(super) struct ManagedHookQuery {
    os: ManagedHookOs,
    format: MdmTemplateFormat,
    executable: String,
}

#[derive(Default)]
struct ManagedPolicyCache {
    next_tick: u64,
    entries: BTreeMap<(String, String), CachedManagedPolicy>,
}

struct CachedManagedPolicy {
    packs_rev: u64,
    kill_switch_rev: u64,
    is_default_essentials: bool,
    kill_switch: KillSwitchState,
    packs: Arc<Vec<PolicyPack>>,
    rules: Arc<Vec<CompiledRuleMeta>>,
    last_used: u64,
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

    let (packs, rules) = match cached_compiled_policy(&state, &auth.tenant_id).await {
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

pub(super) async fn cached_compiled_policy(
    state: &AppState,
    org_id: &str,
) -> Result<(Arc<Vec<PolicyPack>>, Arc<Vec<CompiledRuleMeta>>), ApiError> {
    let cache = COMPILED_POLICY_CACHE.get_or_init(|| Mutex::new(ManagedPolicyCache::default()));
    let key = (state.revisions.instance_id().to_owned(), org_id.to_owned());
    let packs_rev = state.revisions.current(CollectionKind::Packs);
    let kill_switch_rev = state.revisions.current(CollectionKind::KillSwitch);
    let (packs_to_compile, is_default_essentials, kill_switch) = {
        let guard = state.inner.read().await;
        let org_packs = guard.packs_for(org_id);
        let is_default = org_packs.is_empty();
        let org_kill_switch = guard.kill_switch_for(org_id);
        if let Ok(mut table) = cache.lock() {
            let ManagedPolicyCache { next_tick, entries } = &mut *table;
            if let Some(hit) = entries.get_mut(&key)
                && hit.packs_rev == packs_rev
                && hit.kill_switch_rev == kill_switch_rev
                && hit.is_default_essentials == is_default
                && hit.kill_switch == *org_kill_switch
            {
                *next_tick = next_tick.saturating_add(1);
                hit.last_used = *next_tick;
                return Ok((Arc::clone(&hit.packs), Arc::clone(&hit.rules)));
            }
        }
        let effective_packs = if is_default {
            vec![essentials_pack()]
        } else {
            org_packs.to_vec()
        };
        (effective_packs, is_default, org_kill_switch.clone())
    };

    let compiled = tokio::task::spawn_blocking(move || {
        let rules = compile_managed_hook_policy(&packs_to_compile, &kill_switch)
            .map_err(|_| internal_error("active policy packs could not be compiled"))?;
        Ok::<_, ApiError>((Arc::new(packs_to_compile), kill_switch, Arc::new(rules)))
    })
    .await
    .map_err(|_| internal_error("policy compilation worker failed"))??;

    let (packs_arc, kill_switch, rules_arc) = compiled;
    let max_entries = state.limits.server.detect.max_engines_cache.max(1);
    if let Ok(mut table) = cache.lock() {
        let should_insert = table
            .entries
            .get(&key)
            .is_none_or(|cur| cur.packs_rev <= packs_rev && cur.kill_switch_rev <= kill_switch_rev);
        if should_insert {
            while !table.entries.contains_key(&key) && table.entries.len() >= max_entries {
                let oldest = table
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(entry_key, _)| entry_key.clone());
                match oldest {
                    Some(entry_key) => {
                        table.entries.remove(&entry_key);
                    }
                    None => break,
                }
            }
            table.next_tick = table.next_tick.saturating_add(1);
            let tick = table.next_tick;
            table.entries.insert(
                key,
                CachedManagedPolicy {
                    packs_rev,
                    kill_switch_rev,
                    is_default_essentials,
                    kill_switch,
                    packs: Arc::clone(&packs_arc),
                    rules: Arc::clone(&rules_arc),
                    last_used: tick,
                },
            );
        }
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
