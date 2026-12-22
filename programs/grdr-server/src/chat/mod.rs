// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod handler;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use axum::Router;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use serde::{Deserialize, Serialize};

use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteHandlerTable, RoutePlane, RouteTableError,
    binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::store::AppState;
use crate::store::outbox::bootstrap::read_trusted_file;
use crate::store::outbox::tuning::tuning;

const CALLBACKS_FILE_ENV: &str = "GRDR_CHAT_CALLBACKS_FILE";
const HANDLERS: RouteHandlerTable<AppState> =
    &[("callback", || RouteBinding::post(handler::callback))];

/// One chat integration whose buttons may approve a pending Ask, declared by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCallbackSpec {
    pub organisation_id: String,
    pub instance_id: String,
    /// The key the chat vendor signs its callbacks with.
    pub signing_secret: SecretRef,
    /// Chat user id to console principal. A chat user who is not listed cannot approve anything.
    pub chat_users: BTreeMap<String, String>,
}

/// The chat callback instances this server answers for, set once at startup.
#[derive(Default)]
pub struct ChatCallbacks {
    instances: OnceLock<BTreeMap<String, Arc<ChatCallbackSpec>>>,
}

impl ChatCallbacks {
    pub(crate) fn load(&self, specs: Vec<ChatCallbackSpec>) -> Result<usize, CodedError> {
        let count = specs.len();
        let instances = specs
            .into_iter()
            .map(|spec| (spec.instance_id.clone(), Arc::new(spec)))
            .collect();
        self.instances.set(instances).map_err(|_| {
            CodedError::new(
                CODE_INVALID_INPUT,
                "The chat callbacks were already loaded.",
                "Load them once at startup.",
            )
        })?;
        Ok(count)
    }

    pub(crate) fn instance(&self, id: &str) -> Option<Arc<ChatCallbackSpec>> {
        self.instances.get().and_then(|m| m.get(id).cloned())
    }
}

impl AppState {
    /// Reads the chat callbacks named by the operator's callbacks file for this organisation.
    pub(crate) fn declared_chat_callbacks(&self) -> Result<Vec<ChatCallbackSpec>, CodedError> {
        let Some(path) = std::env::var_os(CALLBACKS_FILE_ENV) else {
            return Ok(Vec::new());
        };
        let limits = &tuning()?.integrations;
        let text = read_trusted_file(Path::new(&path), limits.poller_sources_file_max_bytes)?;
        if self.outbox_mode() == crate::store::OutboxMode::Shared {
            parse_callbacks_for_org(&text, self.org_id().as_str())
        } else {
            parse_callbacks(&text, self.org_id().as_str())
        }
    }

    /// Starts answering the chat callbacks the operator declared.
    pub fn start_chat_callbacks(&self, specs: Vec<ChatCallbackSpec>) -> Result<usize, CodedError> {
        self.chat.load(specs)
    }

    pub(crate) fn chat_instance_ids(&self) -> Vec<String> {
        self.chat
            .instances
            .get()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }
}

pub(crate) fn declared_chat_instance_orgs()
-> Result<std::collections::BTreeMap<String, grdr_ports::OrgId>, CodedError> {
    let Some(path) = std::env::var_os(CALLBACKS_FILE_ENV) else {
        return Ok(std::collections::BTreeMap::new());
    };
    let limits = &tuning()?.integrations;
    let text = read_trusted_file(Path::new(&path), limits.poller_sources_file_max_bytes)?;
    let specs: Vec<ChatCallbackSpec> = serde_json::from_str(&text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The chat callbacks file is not valid: {e}"),
            "Fix the chat callbacks file.",
        )
    })?;
    crate::vpa::instance_owners(
        specs
            .into_iter()
            .map(|spec| (spec.instance_id, spec.organisation_id)),
        "Chat callback",
    )
}

pub(crate) fn parse_callbacks_for_org(
    text: &str,
    expected_org: &str,
) -> Result<Vec<ChatCallbackSpec>, CodedError> {
    let mut specs: Vec<ChatCallbackSpec> = serde_json::from_str(text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The chat callbacks file is not valid: {e}"),
            "Fix the chat callbacks file.",
        )
    })?;
    let mut seen = BTreeSet::new();
    for spec in &specs {
        if !seen.insert(spec.instance_id.clone()) {
            return Err(crate::vpa::duplicate_instance(
                "Chat callback",
                &spec.instance_id,
            ));
        }
    }
    specs.retain(|spec| spec.organisation_id == expected_org);
    for spec in &specs {
        if spec.instance_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Chat callback `{}` is not valid.", spec.instance_id),
                "Use the console tenant and a unique non-empty instance id.",
            ));
        }
    }
    Ok(specs)
}

pub(crate) fn parse_callbacks(
    text: &str,
    expected_org: &str,
) -> Result<Vec<ChatCallbackSpec>, CodedError> {
    let specs: Vec<ChatCallbackSpec> = serde_json::from_str(text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The chat callbacks file is not valid: {e}"),
            "Fix the chat callbacks file.",
        )
    })?;
    let mut seen = BTreeSet::new();
    for spec in &specs {
        if spec.organisation_id != expected_org
            || spec.instance_id.is_empty()
            || !seen.insert(spec.instance_id.clone())
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Chat callback `{}` is not valid.", spec.instance_id),
                "Use the console tenant and a unique non-empty instance id.",
            ));
        }
    }
    Ok(specs)
}

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

/// The route a chat vendor calls when someone presses an approve button. The call carries no
/// console token: the handler checks the vendor's signature before it reads anything.
pub fn try_routes() -> Result<Router<AppState>, RouteTableError> {
    mount_owner_routes(
        OwnerModule::Chat,
        ListenerKind::Api,
        RoutePlane::Console,
        |_| true,
        binding_for,
    )
}
