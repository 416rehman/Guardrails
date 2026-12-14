// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use grdr_model::proto_conv::{
    browser_policy_to_proto, pack_to_proto, proto_to_approval_grade, proto_to_mode,
    proto_to_rule_match, replay_to_proto, rule_to_proto,
};
use grdr_model::{
    CreateRuleInput, PolicyAuditSource, UpdateBrowserAppPolicyInput, UpdateRuleInput,
    UpdateRuleModeInput,
};
use grdr_proto::api::policy::{CreateRuleRequest, UpdateRuleRequest};
use grdr_proto::common::{CollectionKind, Mode as ProtoMode};
use grdr_proto::wire_lookup::enum_from_json_wire_or_proto;

use crate::auth::AuthContext;
use crate::rpc::revision_for_ctx;
use crate::store::{AppState, policy_ops::PolicyWriter};

use super::super::gitops::{GitopsStore, api_error_json_response};
use super::authz::{AssuranceRule, RestPolicy, authorize_rest};
use super::collections::{etag_not_modified, with_etag};
use super::json_scan::{JsonBounds, obj_opt_bool, obj_strict_opt_bool, parse_json_bytes};

pub async fn list_packs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("policy:read")) {
        return api_error_json_response(&err);
    }
    let rev = revision_for_ctx(&state, &auth, CollectionKind::Packs, "packs");
    if let Some(not_mod) = etag_not_modified(&headers, &rev) {
        return not_mod;
    }
    let guard = state.inner.read().await;
    let packs: Vec<_> = guard
        .packs_with_hits_for(&auth.tenant_id)
        .iter()
        .map(pack_to_proto)
        .collect();
    with_etag(
        (
            StatusCode::OK,
            Json(json!({ "packs": packs, "revision": rev })),
        )
            .into_response(),
        &rev,
    )
}

pub async fn list_browser_policies(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("policy:read")) {
        return api_error_json_response(&err);
    }
    let policies: Vec<_> = state
        .list_browser_policies(&auth.tenant_id)
        .await
        .iter()
        .map(browser_policy_to_proto)
        .collect();
    let tag =
        super::etag::source_etag(&state, &auth, super::endpoints::EtagSource::BrowserPolicies);
    super::etag::with_tag(Json(json!({ "policies": policies })).into_response(), &tag)
}

pub async fn update_browser_policy(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("policy:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let _policy = match gitops.require_unlocked_for_direct_write(&auth).await {
        Ok(guard) => guard,
        Err(err) => return api_error_json_response(&err),
    };
    let Ok(Value::Object(obj)) =
        parse_json_bytes(&body, JsonBounds::request(&state.limits.server.rest))
    else {
        return bad_arg("Invalid UpdateBrowserPolicy JSON");
    };
    let mode = match obj.get("mode").filter(|v| !v.is_null()) {
        Some(v) => match parse_mode_value(v) {
            Some(m) => Some(m),
            None => return bad_arg("Invalid browser policy mode"),
        },
        None => None,
    };
    let block_file_uploads =
        match obj_strict_opt_bool(&obj, "blockFileUploads", "block_file_uploads") {
            Ok(v) => v,
            Err(msg) => return bad_arg(&msg),
        };
    let block_secret_paste =
        match obj_strict_opt_bool(&obj, "blockSecretPaste", "block_secret_paste") {
            Ok(v) => v,
            Err(msg) => return bad_arg(&msg),
        };
    let managed_extension_only =
        match obj_strict_opt_bool(&obj, "managedExtensionOnly", "managed_extension_only") {
            Ok(v) => v,
            Err(msg) => return bad_arg(&msg),
        };
    let input = UpdateBrowserAppPolicyInput {
        mode,
        block_file_uploads,
        block_secret_paste,
        managed_extension_only,
    };
    let writer = match PolicyWriter::new(&auth, PolicyAuditSource::Api) {
        Ok(writer) => writer,
        Err(err) => return api_error_json_response(&err.into()),
    };
    match state.update_browser_policy(writer, &id, input).await {
        Ok(updated) => {
            state.bump_revision(CollectionKind::BrowserPolicies);
            state.bump_revision(CollectionKind::AuditEvents);
            Json(json!({ "policy": browser_policy_to_proto(&updated) })).into_response()
        }
        Err(err) => api_error_json_response(&err.into()),
    }
}

pub async fn create_rule(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("policy:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let _policy = match gitops.require_unlocked_for_direct_write(&auth).await {
        Ok(guard) => guard,
        Err(err) => return api_error_json_response(&err),
    };
    let req: CreateRuleRequest = match super::decode_rest_proto_json(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let writer = match PolicyWriter::new(&auth, PolicyAuditSource::Api) {
        Ok(writer) => writer,
        Err(err) => return api_error_json_response(&err.into()),
    };
    let Some(mode) = proto_to_mode(req.mode) else {
        return bad_arg("Invalid mode");
    };
    let matcher = match req.matcher.map(proto_to_rule_match).transpose() {
        Ok(Some(m)) => m,
        Ok(None) => return bad_arg("Rule matcher is required"),
        Err(msg) => return bad_arg(&msg),
    };
    match state
        .create_rule(
            writer,
            CreateRuleInput {
                pack_id: req.pack_id,
                title: req.title,
                description: req.description,
                mode,
                min_grade: req.min_grade.and_then(proto_to_approval_grade),
                matcher,
                reason_template: req.reason_template,
                cedar: req.cedar,
            },
        )
        .await
    {
        Ok(rule) => Json(json!({ "rule": rule_to_proto(&rule) })).into_response(),
        Err(err) => api_error_json_response(&err.into()),
    }
}

pub async fn update_rule(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("policy:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let _policy = match gitops.require_unlocked_for_direct_write(&auth).await {
        Ok(guard) => guard,
        Err(err) => return api_error_json_response(&err),
    };
    let req: UpdateRuleRequest = match super::decode_rest_proto_json(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let writer = match PolicyWriter::new(&auth, PolicyAuditSource::Api) {
        Ok(writer) => writer,
        Err(err) => return api_error_json_response(&err.into()),
    };
    let matcher = match req.matcher.map(proto_to_rule_match).transpose() {
        Ok(m) => m,
        Err(msg) => return bad_arg(&msg),
    };
    match state
        .update_rule(
            writer,
            &id,
            UpdateRuleInput {
                title: req.title,
                description: req.description,
                mode: req.mode.and_then(proto_to_mode),
                min_grade: req.min_grade.and_then(proto_to_approval_grade),
                matcher,
                reason_template: req.reason_template,
                cedar: req.cedar,
            },
        )
        .await
    {
        Ok(rule) => Json(json!({ "rule": rule_to_proto(&rule) })).into_response(),
        Err(err) => api_error_json_response(&err.into()),
    }
}

pub async fn delete_rule(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("policy:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let _policy = match gitops.require_unlocked_for_direct_write(&auth).await {
        Ok(guard) => guard,
        Err(err) => return api_error_json_response(&err),
    };
    let writer = match PolicyWriter::new(&auth, PolicyAuditSource::Api) {
        Ok(writer) => writer,
        Err(err) => return api_error_json_response(&err.into()),
    };
    match state.delete_rule(writer, &id).await {
        Ok(rule) => Json(json!({ "deleted": true, "id": rule.id })).into_response(),
        Err(err) => api_error_json_response(&err.into()),
    }
}

pub async fn rule_action(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Path(action_path): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let Some((id, action)) = action_path.split_once(':') else {
        return (StatusCode::NOT_FOUND, Json(json!({ "code": "not_found" }))).into_response();
    };
    match action {
        "mode" => {
            if let Err(err) = authorize_rest(
                &auth,
                RestPolicy::human_write("policy:write", AssuranceRule::Confirmed),
            ) {
                return api_error_json_response(&err);
            }
            let _policy = match gitops.require_unlocked_for_direct_write(&auth).await {
                Ok(guard) => guard,
                Err(err) => return api_error_json_response(&err),
            };
            let Ok(Value::Object(obj)) =
                parse_json_bytes(&body, JsonBounds::request(&state.limits.server.rest))
            else {
                return bad_arg("Invalid UpdateRuleModeRequest JSON");
            };
            let Some(mode) = obj.get("mode").and_then(parse_mode_value) else {
                return bad_arg("Invalid mode");
            };
            let writer = match PolicyWriter::new(&auth, PolicyAuditSource::Api) {
                Ok(writer) => writer,
                Err(err) => return api_error_json_response(&err.into()),
            };
            let replay_confirmed = obj_opt_bool(&obj, "replayConfirmed", "replay_confirmed");
            match state
                .update_rule_mode(
                    writer,
                    id,
                    UpdateRuleModeInput {
                        mode,
                        replay_confirmed,
                    },
                )
                .await
            {
                Ok(rule) => Json(json!({ "rule": rule_to_proto(&rule) })).into_response(),
                Err(err) => api_error_json_response(&err.into()),
            }
        }
        "replay" => {
            if let Err(err) = authorize_rest(&auth, RestPolicy::read("policy:read")) {
                return api_error_json_response(&err);
            }
            let Ok(Value::Object(obj)) =
                parse_json_bytes(&body, JsonBounds::request(&state.limits.server.rest))
            else {
                return bad_arg("Invalid ReplayRuleRequest JSON");
            };
            let Some(candidate_mode) = obj
                .get("candidateMode")
                .or_else(|| obj.get("candidate_mode"))
                .and_then(parse_mode_value)
            else {
                return bad_arg("Invalid candidate_mode");
            };
            match state.replay_rule(&auth.tenant_id, id, candidate_mode).await {
                Ok(sum) => Json(json!({ "summary": replay_to_proto(&sum) })).into_response(),
                Err(err) => api_error_json_response(&err.into()),
            }
        }
        _ => (StatusCode::NOT_FOUND, Json(json!({ "code": "not_found" }))).into_response(),
    }
}

fn parse_mode_value(val: &Value) -> Option<grdr_model::Mode> {
    enum_from_json_wire_or_proto::<ProtoMode>("grdr.common.v1alpha1.Mode", val)
        .filter(|&v| v != ProtoMode::Unspecified)
        .and_then(|v| proto_to_mode(v.into()))
}

pub(crate) fn bad_arg(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "code": "invalid_argument", "message": msg })),
    )
        .into_response()
}
