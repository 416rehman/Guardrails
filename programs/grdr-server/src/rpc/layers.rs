// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Layer settings: the effective policy per organisation, group or device, and one layer's mode
//! and lock for a rule (design 12 section 7).

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_core::detect::tunables::parse_layer_kind;
use grdr_model::proto_conv::{mode_to_proto, proto_to_mode};
use grdr_model::{
    EffectiveRuleSetting, LayerLock, LayerScope, LayerViolation, PolicyAuditSource, SettingSource,
};
use grdr_proto::api::policy::{
    EffectiveRuleView, GetEffectivePolicyRequest, GetEffectivePolicyResponse, LayerViolationView,
    SetLayerRuleRequest, SetLayerRuleResponse,
};
use grdr_proto::common::CollectionKind;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::rpc::{revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;
use crate::store::policy_layers::{LayerRuleChange, PolicyView, SetLayerRuleInput, scope_error};
use crate::store::policy_ops::PolicyWriter;

const SOURCE_PACK: &str = "pack";

pub async fn get_effective_policy(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/GetEffectivePolicy",
        state,
        request,
        |state, auth, req: GetEffectivePolicyRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Packs, "effective_policy");
            let view = {
                let guard = state.inner.read().await;
                match (req.device_id.as_deref(), req.group_id.as_deref()) {
                    (Some(device), _) => PolicyView::device(&guard, &auth.tenant_id, device),
                    (None, Some(group)) => PolicyView::group(group),
                    (None, None) => PolicyView::organisation(),
                }
            };
            let policy = state.effective_policy(&auth.tenant_id, &view).await?;
            Ok((
                GetEffectivePolicyResponse {
                    effective_hash: policy.effective_hash,
                    rules: policy.rules.iter().map(rule_to_view).collect(),
                    violations: policy.violations.iter().map(violation_to_view).collect(),
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn set_layer_rule(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/SetLayerRule",
        state,
        request,
        |state, auth, req: SetLayerRuleRequest| async move {
            let kind = parse_layer_kind(&req.layer).ok_or_else(|| {
                bad_request(
                    "INVALID_LAYER",
                    "Unknown policy layer.",
                    "Use provider, org, group or device.",
                )
            })?;
            let scope = LayerScope::new(kind, req.scope_id.as_deref()).map_err(scope_error)?;
            let setting = if req.reset.unwrap_or(false) {
                None
            } else {
                let mode = proto_to_mode(req.mode).ok_or_else(|| {
                    bad_request(
                        "INVALID_MODE",
                        "Missing or invalid enforcement mode.",
                        "Supply Off, Watch, Ask, or Block, or reset the setting.",
                    )
                })?;
                let lock = if req.locked {
                    LayerLock::Locked
                } else {
                    LayerLock::Default
                };
                Some((mode, lock))
            };
            let writer = PolicyWriter::new(&auth, PolicyAuditSource::Console)?;
            let change = state
                .set_layer_rule(
                    writer,
                    SetLayerRuleInput {
                        scope,
                        rule_id: req.rule_id,
                        setting,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::Packs);
            state.bump_revision(CollectionKind::AuditEvents);
            let response = match change {
                LayerRuleChange::Applied(rule) => SetLayerRuleResponse {
                    rule: Some(rule_to_view(&rule)),
                    violation: None,
                },
                LayerRuleChange::Dropped(violation) => SetLayerRuleResponse {
                    rule: None,
                    violation: Some(violation_to_view(&violation)),
                },
            };
            Ok((response, None))
        },
    )
    .await
}

fn bad_request(reason: &'static str, message: &'static str, fix: &'static str) -> ApiError {
    ApiError::invalid_argument(CODE_API_BAD_REQUEST, reason, message, fix)
}

fn rule_to_view(rule: &EffectiveRuleSetting) -> EffectiveRuleView {
    let (source_layer, source_scope_id) = match &rule.source {
        SettingSource::Pack => (SOURCE_PACK.to_owned(), None),
        SettingSource::Layer(scope) => (scope.kind.label().to_owned(), scope.id.clone()),
    };
    EffectiveRuleView {
        rule_id: rule.rule_id.clone(),
        pack_id: rule.pack_id.clone(),
        mode: mode_to_proto(rule.mode),
        locked: rule.lock == LayerLock::Locked,
        source_layer,
        source_scope_id,
    }
}

fn violation_to_view(violation: &LayerViolation) -> LayerViolationView {
    LayerViolationView {
        layer: violation.scope.kind.label().to_owned(),
        scope_id: violation.scope.id.clone(),
        rule_id: violation.rule_id.clone(),
        attempted_mode: mode_to_proto(violation.attempted),
        detail: violation.detail.clone(),
    }
}
