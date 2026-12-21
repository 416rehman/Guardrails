// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_core::detect::tunables::{
    ResolvedTunable, TunableValue, parse_layer_kind, polarity_label,
};
use grdr_model::LayerLock;
use grdr_proto::api::policy::{
    ListRuleTunablesRequest, ListRuleTunablesResponse, RuleTunableValue, RuleTunableView,
    SetRuleTunableRequest, SetRuleTunableResponse,
};
use grdr_proto::common::CollectionKind;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::rpc::{revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;
use crate::store::rule_tunables::SetRuleTunableInput;

const KIND_INTEGER: &str = "integer";
const KIND_DURATION: &str = "duration_secs";
const KIND_LIST: &str = "list";

pub async fn list_rule_tunables(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/ListRuleTunables",
        state,
        request,
        |state, auth, req: ListRuleTunablesRequest| async move {
            let rev =
                revision_for_ctx(&state, &auth, CollectionKind::RuleTunables, "rule_tunables");
            let resolved = state
                .list_rule_tunables(
                    &auth.tenant_id,
                    req.rule_id.as_deref(),
                    req.group_id.as_deref(),
                    req.device_id.as_deref(),
                )
                .await;
            Ok((
                ListRuleTunablesResponse {
                    tunables: resolved.iter().map(tunable_to_proto).collect(),
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn set_rule_tunable(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/SetRuleTunable",
        state,
        request,
        |state, auth, req: SetRuleTunableRequest| async move {
            let layer = parse_layer_kind(&req.layer).ok_or_else(|| {
                bad_request(
                    "INVALID_TUNABLE_LAYER",
                    "Unknown policy layer for a tunable.",
                    "Use provider, org, group, device or user.",
                )
            })?;
            let value = if req.reset.unwrap_or(false) {
                None
            } else {
                let raw = req.value.as_option().ok_or_else(|| {
                    bad_request(
                        "MISSING_TUNABLE_VALUE",
                        "A tunable change needs a value or a reset.",
                        "Send a value, or set reset to restore the inherited value.",
                    )
                })?;
                Some(value_from_proto(raw)?)
            };
            let resolved = state
                .set_rule_tunable(
                    &auth,
                    SetRuleTunableInput {
                        rule_id: req.rule_id,
                        name: req.name,
                        layer,
                        scope_id: req.scope_id,
                        value,
                        locked: req.locked,
                        reason: req.reason,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                SetRuleTunableResponse {
                    tunable: Some(tunable_to_proto(&resolved)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

fn bad_request(reason: &'static str, message: &'static str, fix: &'static str) -> ApiError {
    ApiError::invalid_argument(CODE_API_BAD_REQUEST, reason, message, fix)
}

fn value_from_proto(raw: &RuleTunableValue) -> Result<TunableValue, ApiError> {
    match raw.value_kind.as_str() {
        KIND_INTEGER => raw.integer_value.map(TunableValue::Integer),
        KIND_DURATION => raw.duration_secs.map(TunableValue::DurationSecs),
        KIND_LIST => Some(TunableValue::List(raw.list_values.clone())),
        _ => None,
    }
    .ok_or_else(|| {
        bad_request(
            "INVALID_TUNABLE_VALUE",
            "The tunable value does not match its declared kind.",
            "Send integer, duration_secs or list with the matching value field.",
        )
    })
}

fn value_to_proto(value: &TunableValue) -> RuleTunableValue {
    let mut out = RuleTunableValue::default();
    match value {
        TunableValue::Integer(v) => {
            out.value_kind = KIND_INTEGER.into();
            out.integer_value = Some(*v);
        }
        TunableValue::DurationSecs(v) => {
            out.value_kind = KIND_DURATION.into();
            out.duration_secs = Some(*v);
        }
        TunableValue::List(items) => {
            out.value_kind = KIND_LIST.into();
            out.list_values.clone_from(items);
        }
    }
    out
}

fn tunable_to_proto(item: &ResolvedTunable) -> RuleTunableView {
    RuleTunableView {
        rule_id: item.rule_id.clone(),
        rule_title: item.rule_title.clone(),
        name: item.name.clone(),
        description: item.description.clone(),
        default_value: Some(value_to_proto(&item.default_value)).into(),
        effective_value: Some(value_to_proto(&item.effective_value)).into(),
        overridden: item.overridden,
        source_layer: item.source_layer.as_str().into(),
        scope_id: item.scope_id.clone(),
        locked: item.lock == LayerLock::Locked,
        min_bound: item.min_bound,
        max_bound: item.max_bound,
        polarity: polarity_label(item.polarity_vs_default).into(),
        ..Default::default()
    }
}
