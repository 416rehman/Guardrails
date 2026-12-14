// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use grdr_core::policy::{CompileOptions, compile_packs_with_options};
use grdr_integrations::notifications::NotificationAlert;
use grdr_integrations::{
    chat_callback_json, verify_chat_callback_action, verify_chat_callback_signature,
};
use grdr_model::{
    ApprovalGrade, ApprovalRequest, ApprovalState, DecideApprovalInput, FindingClass, GrantScope,
    KillSwitchState, PolicyPack,
};
use jiff::Timestamp;
use serde_json::Value;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::outbox::OutboxWorker;
use crate::store::{AppState, OutboxMode, org_owns_record};

const TIMESTAMP_HEADER: &str = "x-slack-request-timestamp";
const SIGNATURE_HEADER: &str = "x-slack-signature";
const APPROVE_ACTION_PREFIX: &str = "approve:";
const APPROVAL_NOTE: &str = "Approved from chat";
const SELF_APPROVER: &str = "self";
const CHAT_SESSION: &str = "chat-callback";

/// The alert id a callback is about: a top-level or nested `alert_id`, or the id in an
/// `approve:{id}:{author}` button value.
fn bound_alert_id(body: &Value) -> Option<String> {
    let direct = body
        .get("alert_id")
        .or_else(|| body.pointer("/data/alert_id"))
        .and_then(Value::as_str);
    if let Some(id) = direct {
        return Some(id.to_owned());
    }
    body.get("actions")?
        .as_array()?
        .iter()
        .filter_map(|action| action.get("value")?.as_str())
        .find_map(|value| value.strip_prefix(APPROVE_ACTION_PREFIX))
        .and_then(|rest| rest.split(':').next())
        .map(ToOwned::to_owned)
}

/// The chat user who pressed the button, as Slack and Slack-compatible services report it.
fn acting_chat_user(body: &Value) -> Option<&str> {
    body.pointer("/user/id").and_then(Value::as_str)
}

/// The alert a person pressed a button on, rebuilt from the pending Ask it announced. Its author
/// is the person the requesting device belongs to.
fn alert_of(approval: &ApprovalRequest, author: &str) -> NotificationAlert {
    NotificationAlert {
        alert_id: approval.id.clone(),
        finding_class: FindingClass::PolicyViolation,
        severity_label: String::new(),
        title: approval.rule_title.clone(),
        untrusted_summary: String::new(),
        console_url: String::new(),
        rule_id: approval.rule_id.clone(),
        rule_min_grade: approval.required_grade,
        author_principal_id: author.to_owned(),
        created_at: approval.requested_at,
    }
}

/// Chat may decide a rule only when its minimum grade is G0 and its approver is not the person
/// the request is about. A rule the packs no longer hold is refused.
fn chat_may_decide(packs: &[PolicyPack], rule_id: &str, now: Timestamp) -> bool {
    let Ok(compiled) = compile_packs_with_options(
        packs,
        &KillSwitchState::Inactive,
        CHAT_SESSION,
        CHAT_SESSION,
        &CompileOptions::default(),
        now,
    ) else {
        return false;
    };
    compiled.active_rules.iter().any(|meta| {
        meta.rule_id == rule_id
            && meta.min_grade == ApprovalGrade::G0
            && !meta.approver.trim().eq_ignore_ascii_case(SELF_APPROVER)
    })
}

/// What a press that is not accepted gets, whatever the reason, so a caller learns nothing about
/// which approvals are pending, who owns a device or which rules chat may decide.
fn refused() -> Response {
    StatusCode::FORBIDDEN.into_response()
}

pub(super) async fn callback(
    State(state): State<AppState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(spec) = state.chat.instance(&instance_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let (Some(timestamp), Some(signature)) = (
        header(TIMESTAMP_HEADER).and_then(|v| v.parse::<i64>().ok()),
        header(SIGNATURE_HEADER),
    ) else {
        return refused();
    };
    let Ok(worker) = OutboxWorker::for_app_state(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let org = state.org_id().clone();
    let secret = match worker
        .resolve_secret_refs_cached(&org, &[&spec.signing_secret])
        .await
    {
        Ok(mut secrets) => secrets.remove(&spec.signing_secret.key),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let Some(secret) = secret else {
        tracing::error!(instance = %instance_id, "chat callback signing secret is not provisioned");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let now = Timestamp::now();
    if verify_chat_callback_signature(
        timestamp,
        now.as_second(),
        signature,
        secret.as_bytes(),
        &body,
    )
    .is_err()
    {
        return refused();
    }
    let Some(parsed) = chat_callback_json(&body) else {
        return refused();
    };
    let (Some(alert_id), Some(chat_user)) = (bound_alert_id(&parsed), acting_chat_user(&parsed))
    else {
        return refused();
    };
    let Some(principal) = spec
        .chat_users
        .get(chat_user)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        tracing::warn!(instance = %instance_id, "chat callback from an unmapped user refused");
        return refused();
    };
    if !state
        .organisation_directory
        .current(state.org_id())
        .is_ok_and(|org| {
            org.is_some_and(|o| o.state == crate::store::organisation::OrganisationState::Active)
        })
    {
        return refused();
    }
    let local = state.outbox_mode() != OutboxMode::Shared;
    if !local && spec.organisation_id != org.as_str() {
        return refused();
    }
    let (approval, author, packs) = {
        let guard = state.inner.read().await;
        let Some(approval) = guard
            .approvals
            .iter()
            .find(|a| {
                a.id == alert_id
                    && matches!(a.state, ApprovalState::Pending { .. })
                    && org_owns_record(
                        &guard,
                        &spec.organisation_id,
                        org.as_str(),
                        &a.session_id,
                        &a.device_id,
                        local,
                    )
            })
            .cloned()
        else {
            return refused();
        };
        let author = guard
            .device_owners
            .get(&approval.device_id)
            .filter(|owner| owner.bound_at <= approval.requested_at)
            .map(|owner| owner.user_id.clone());
        let device_user = guard
            .devices
            .iter()
            .find(|d| d.id == approval.device_id)
            .and_then(|d| d.user_id.clone());
        if device_user.as_deref() == Some(principal.as_str())
            || approval.requested_by.as_deref() == Some(principal.as_str())
        {
            return refused();
        }
        (
            approval,
            author,
            guard.packs_for(&spec.organisation_id).to_vec(),
        )
    };
    let Some(author) = author else {
        tracing::warn!(approval = %approval.id, "chat approval refused: no owner was bound before the Ask");
        return refused();
    };
    if principal == author {
        tracing::warn!(approval = %approval.id, "chat approval refused: mapped principal owns the device");
        return refused();
    }
    if !chat_may_decide(&packs, &approval.rule_id, now) {
        tracing::warn!(approval = %approval.id, "chat approval refused: the rule is not one chat may decide");
        return refused();
    }
    if let Err(err) = verify_chat_callback_action(
        &alert_of(&approval, &author),
        timestamp,
        now.as_second(),
        signature,
        secret.as_bytes(),
        &body,
        &principal,
    ) {
        tracing::warn!(error = %err, "chat callback refused");
        return refused();
    }
    let input = DecideApprovalInput {
        approve: true,
        scope: Some(GrantScope::Once),
        note: Some(APPROVAL_NOTE.to_owned()),
    };
    let auth = AuthContext {
        principal_id: principal.clone(),
        tenant_id: state.org_id().to_string(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["responder".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    match state
        .decide_approval(&spec.organisation_id, &approval.id, input, &auth)
        .await
    {
        Ok(_) => StatusCode::OK.into_response(),
        Err(err) => {
            tracing::warn!(code = %err.code, "chat approval could not be recorded");
            refused()
        }
    }
}
