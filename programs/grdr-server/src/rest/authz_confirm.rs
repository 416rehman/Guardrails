// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Confirmation target resolution and pre-confirmation caller authorization for REST endpoints.

use grdr_model::KillAction;
use grdr_proto::common::ConfirmClass;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::routes::gitops::PROPOSAL_SCOPE;
use crate::routes::rest::endpoints::EndpointSpec;

use super::authz::{ActorRule, AssuranceRule, PlaneRule, RestPolicy, authorize_rest_caller};

pub(super) fn authorize_confirmed_spec(
    state: &crate::store::AppState,
    spec: &EndpointSpec,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    let policy_spec = match spec.operation_id.as_str() {
        "decide_approval" => Some((
            "response:approve",
            None,
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "put_kill_switch" => Some((
            "response:kill",
            None,
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "update_browser_policy"
        | "create_rule"
        | "update_rule"
        | "delete_rule"
        | "set_rule_mode"
        | "cancel_operation" => Some((
            "policy:write",
            None,
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "create_deployment_key" | "delete_deployment_key" => Some((
            "keys:write",
            None,
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            true,
        )),
        "update_webhook_endpoint" | "delete_webhook_endpoint" | "rotate_webhook_key" => Some((
            "webhooks:write",
            None,
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "create_policy_change" => {
            let scope = if auth.allows_scope(PROPOSAL_SCOPE) {
                PROPOSAL_SCOPE
            } else {
                "policy:write"
            };
            Some((
                scope,
                Some("mcp:propose"),
                ActorRule::AnyAuthenticated,
                PlaneRule::ConsoleOnly,
                false,
            ))
        }
        "apply_policy_change" => Some((
            "policy:write",
            Some("mcp:propose"),
            ActorRule::AnyAuthenticated,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "approve_policy_change" => Some((
            "policy:approve",
            None,
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "deny_policy_change" | "cancel_policy_change" | "resume_policy_change" => Some((
            "policy:write",
            Some("policy:approve"),
            ActorRule::HumanOnly,
            PlaneRule::ConsoleOnly,
            false,
        )),
        "upsert_gitops_binding"
        | "request_edit_anyway"
        | "reconcile_gitops_binding"
        | "request_binding_change"
        | "challenge_gitops_operation"
        | "attest_gitops_operation" => Some((
            "operator:write",
            None,
            ActorRule::HumanOnly,
            PlaneRule::OperatorOnly,
            false,
        )),
        _ => None,
    };
    let Some((scope, alt_scope, actor, plane, org_tenant)) = policy_spec else {
        return Ok(());
    };
    authorize_rest_caller(
        Some(state),
        auth,
        RestPolicy {
            scope,
            alt_scope,
            assurance: AssuranceRule::None,
            actor,
            plane,
        },
        org_tenant,
    )
}

pub(super) fn resolve_rest_confirm_spec(
    spec: &EndpointSpec,
    uri_path: &str,
    raw_bytes: &[u8],
) -> (ConfirmClass, Option<String>, String) {
    let class = spec.confirm_class();
    let params = spec.path_param_values(uri_path);
    if spec.operation_id == "put_kill_switch" {
        let parsed = serde_json::from_slice::<serde_json::Value>(raw_bytes).ok();
        let is_release = parsed
            .as_ref()
            .and_then(|v| v.get("action"))
            .and_then(super::response_rest::parse_kill_action)
            == Some(KillAction::Release);
        let phrase = if is_release { "release" } else { "fleet-kill" }.to_owned();
        let summary = if is_release {
            "Release active kill switch".to_owned()
        } else {
            let target = parsed
                .as_ref()
                .and_then(|v| v.get("targetId").or_else(|| v.get("target_id")))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match target {
                Some(t) => format!("Engage kill switch on {t}"),
                None => "Engage kill switch".to_owned(),
            }
        };
        return (ConfirmClass::Typed, Some(phrase), summary);
    }

    let target_param = ["id", "device_id", "revision_id"]
        .into_iter()
        .find_map(|key| {
            params
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    let summary = match &target_param {
        Some(target) => format!("{} ({target})", spec.summary),
        None => spec.summary.clone(),
    };
    let expected_typed = if class == ConfirmClass::Typed {
        target_param
    } else {
        None
    };
    (class, expected_typed, summary)
}
