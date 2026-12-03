// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex, OnceLock};

use grdr_crypto::{constant_time_eq, encode_lower_hex, hmac_sha256, sha256_hex};
use grdr_model::ApprovalGrade;
use grdr_schema::json_scan::{JsonBounds, parse_json_bytes};
use grdr_schema::limits::load_embedded_limits;
use serde_json::{Value, json};
use url::Url;

use crate::IntegrationError;
use crate::notifications::{
    NotificationAlert, SoarGeneratedArtifacts, SyncOrigin, TicketLinkRecord, TicketVendor,
};

const CALLBACK_REPLAY_WINDOW_SECS: i64 = 300;
const MAX_CALLBACK_REPLAY_ENTRIES: usize = 10_000;

static CALLBACK_REPLAY_SEEN: OnceLock<Mutex<BTreeMap<String, i64>>> = OnceLock::new();
static CALLBACK_JSON_BOUNDS: LazyLock<Option<JsonBounds>> = LazyLock::new(|| {
    load_embedded_limits()
        .ok()
        .map(|limits| JsonBounds::request(&limits.server.rest))
});

pub(crate) fn safe_console_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return None;
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(trimmed)
}

fn json_binds_alert(val: &Value, expected_alert_id: &str) -> bool {
    if val.get("alert_id").and_then(Value::as_str) == Some(expected_alert_id) {
        return true;
    }
    if val.pointer("/data/alert_id").and_then(Value::as_str) == Some(expected_alert_id) {
        return true;
    }
    if let Some(actions) = val.get("actions").and_then(Value::as_array) {
        let prefix = format!("approve:{expected_alert_id}:");
        for action in actions {
            if let Some(value) = action.get("value").and_then(Value::as_str)
                && value.starts_with(&prefix)
            {
                return true;
            }
        }
    }
    false
}

/// The JSON a chat vendor posted: the body itself, or the `payload` field of a form-encoded body,
/// which is how Slack and Slack-compatible services send button presses.
#[must_use]
pub fn chat_callback_json(raw_body: &[u8]) -> Option<Value> {
    let bounds = (*CALLBACK_JSON_BOUNDS)?;
    if raw_body.len() > bounds.max_bytes {
        return None;
    }
    if let Ok(val) = parse_json_bytes(raw_body, bounds) {
        return Some(val);
    }
    url::form_urlencoded::parse(raw_body)
        .find(|(k, _)| k == "payload")
        .and_then(|(_, v)| parse_json_bytes(v.as_bytes(), bounds).ok())
}

fn callback_body_binds_alert(raw_body: &[u8], expected_alert_id: &str) -> bool {
    let Some(bounds) = *CALLBACK_JSON_BOUNDS else {
        return false;
    };
    if expected_alert_id.is_empty() || raw_body.len() > bounds.max_bytes {
        return false;
    }
    if let Some(val) = chat_callback_json(raw_body) {
        return json_binds_alert(&val, expected_alert_id);
    }
    url::form_urlencoded::parse(raw_body).any(|(k, v)| k == "alert_id" && v == expected_alert_id)
}

fn record_callback_replay(replay_digest: &str, now_secs: i64) -> Result<(), IntegrationError> {
    let seen = CALLBACK_REPLAY_SEEN.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = seen.lock().map_err(|_| {
        IntegrationError::OutboxState("chat callback replay cache poisoned".to_owned())
    })?;
    guard.retain(|_, seen_at| now_secs.saturating_sub(*seen_at) <= CALLBACK_REPLAY_WINDOW_SECS);
    if guard.contains_key(replay_digest) {
        return Err(IntegrationError::EgressDenied(
            "chat callback replay detected".to_owned(),
        ));
    }
    if guard.len() >= MAX_CALLBACK_REPLAY_ENTRIES
        && let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, seen_at)| **seen_at)
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest_key);
    }
    guard.insert(replay_digest.to_owned(), now_secs);
    Ok(())
}

/// Checks that a chat callback is fresh and signed by the vendor's key, and nothing else: it
/// says nothing about the alert, the people or the rule, so a caller can run it before looking
/// anything up.
pub fn verify_chat_callback_signature(
    callback_timestamp_secs: i64,
    now_secs: i64,
    signature_hex: &str,
    signing_secret: &[u8],
    raw_body: &[u8],
) -> Result<(), IntegrationError> {
    if signing_secret.is_empty() {
        return Err(IntegrationError::EgressDenied(
            "chat callback signing secret must not be empty".to_owned(),
        ));
    }
    if now_secs.abs_diff(callback_timestamp_secs)
        > u64::try_from(CALLBACK_REPLAY_WINDOW_SECS).unwrap_or(300)
    {
        return Err(IntegrationError::EgressDenied(
            "chat callback timestamp outside 5-minute window".to_owned(),
        ));
    }
    let mut base = format!("v0:{callback_timestamp_secs}:").into_bytes();
    base.extend_from_slice(raw_body);
    let expected_hex = format!(
        "v0={}",
        encode_lower_hex(&hmac_sha256(signing_secret, &base))
    );
    if !constant_time_eq(expected_hex.as_bytes(), signature_hex.as_bytes()) {
        return Err(IntegrationError::EgressDenied(
            "chat callback signature mismatch".to_owned(),
        ));
    }
    Ok(())
}

pub fn verify_chat_callback_action(
    alert: &NotificationAlert,
    callback_timestamp_secs: i64,
    now_secs: i64,
    signature_hex: &str,
    signing_secret: &[u8],
    raw_body: &[u8],
    acting_principal_id: &str,
) -> Result<(), IntegrationError> {
    if signing_secret.is_empty() {
        return Err(IntegrationError::EgressDenied(
            "chat callback signing secret must not be empty".to_owned(),
        ));
    }
    if alert.rule_min_grade != ApprovalGrade::G0 {
        return Err(IntegrationError::ForbiddenScope(format!(
            "chat callback rejected: rule `{}` grade {:?} is not G0",
            alert.rule_id, alert.rule_min_grade
        )));
    }
    let actor_norm = acting_principal_id.trim().to_ascii_lowercase();
    let author_norm = alert.author_principal_id.trim().to_ascii_lowercase();
    if actor_norm.is_empty() || actor_norm == author_norm {
        return Err(IntegrationError::ForbiddenScope(
            "chat callback approver cannot approve own item or be unmapped".to_owned(),
        ));
    }
    verify_chat_callback_signature(
        callback_timestamp_secs,
        now_secs,
        signature_hex,
        signing_secret,
        raw_body,
    )?;
    if !callback_body_binds_alert(raw_body, &alert.alert_id) {
        return Err(IntegrationError::ForbiddenScope(
            "chat callback body is missing matching alert_id".to_owned(),
        ));
    }
    let mut base = format!("v0:{callback_timestamp_secs}:").into_bytes();
    base.extend_from_slice(raw_body);
    record_callback_replay(&sha256_hex(&base), now_secs)?;
    Ok(())
}

pub fn apply_ticket_sync(
    link: &mut TicketLinkRecord,
    origin: SyncOrigin,
    next_state: &str,
    org_id: &str,
) -> Result<bool, IntegrationError> {
    if matches!(
        link.vendor,
        TicketVendor::ConnectWisePsa | TicketVendor::HaloPsa
    ) {
        if !link.provider_scoped {
            return Err(IntegrationError::ForbiddenScope(
                "PSA ticket sync requires provider tier instance".to_owned(),
            ));
        }
        if !link.org_company_map.contains_key(org_id) {
            return Err(IntegrationError::InvalidManifest(format!(
                "missing organisation-to-external-company mapping for `{org_id}`"
            )));
        }
    }
    let next_digest = sha256_hex(format!("{}:{next_state}", link.external_ticket_id).as_bytes());
    if next_digest == link.last_synced_digest {
        return Ok(false);
    }
    match origin {
        SyncOrigin::Guardrails => {
            link.local_state = next_state.to_owned();
            link.external_state = next_state.to_owned();
        }
        SyncOrigin::ExternalVendor => {
            link.external_state = next_state.to_owned();
            link.local_state = next_state.to_owned();
        }
    }
    link.last_synced_digest = next_digest;
    Ok(true)
}

#[must_use]
pub fn generate_soar_artifacts(
    openapi_spec_version: &str,
    brand_product_name: &str,
    namespace: &str,
) -> SoarGeneratedArtifacts {
    let shuffle_app_json = json!({
        "app_version": "1.0.0",
        "openapi_version": openapi_spec_version,
        "name": brand_product_name,
        "license": "Apache-2.0",
        "actions": [
            { "name": "propose_response", "method": "POST", "path": "/v1/response/propose" },
            { "name": "get_finding", "method": "GET", "path": "/v1/findings/{id}" }
        ]
    });
    let tracecat_template_yaml = format!(
        "type: action\nname: {namespace}_propose_response\nlicense: Apache-2.0\nsource_openapi_version: \"{openapi_spec_version}\"\ninputs:\n  method: POST\n  path: /v1/response/propose\n"
    );
    SoarGeneratedArtifacts {
        shuffle_app_json,
        tracecat_template_yaml,
    }
}
