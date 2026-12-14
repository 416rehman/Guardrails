// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_egress::{DeliveryOutcome, EgressPolicy, HttpRequest, send};
use grdr_export::signatures::{WebhookSigningKey, WebhookSigningScheme, sign_standard_webhook};
use grdr_model::{ApprovalGrade, FindingClass};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::IntegrationError;
use crate::manifest::SecretRef;
use crate::notifications_ops::safe_console_url;
pub use crate::notifications_ops::{
    apply_ticket_sync, chat_callback_json, generate_soar_artifacts, verify_chat_callback_action,
    verify_chat_callback_signature,
};
use crate::saas::sanitize_inert_text;

const DEFAULT_INERT_MAX_CHARS: usize = 280;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationChannelKind {
    Slack,
    Mattermost,
    Teams,
    PagerDuty,
    Alertmanager,
    SignedWebhook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationSigningKeyRef {
    pub scheme: WebhookSigningScheme,
    pub secret_ref: SecretRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousNotificationSigningKey {
    pub key: NotificationSigningKeyRef,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationSigningKeys {
    pub primary: NotificationSigningKeyRef,
    pub previous: Option<PreviousNotificationSigningKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursPolicy {
    pub enabled: bool,
    pub start_hour_utc: u8,
    pub end_hour_utc: u8,
    pub bypass_for_tamper: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAlert {
    pub alert_id: String,
    pub finding_class: FindingClass,
    pub severity_label: String,
    pub title: String,
    pub untrusted_summary: String,
    pub console_url: String,
    pub rule_id: String,
    pub rule_min_grade: ApprovalGrade,
    pub author_principal_id: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatButtonPolicy {
    pub buttons_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PagingDecision {
    SendNow,
    DeferredQuietHours,
    SuppressedNonPagingClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketVendor {
    Jira,
    ServiceNow,
    ConnectWisePsa,
    HaloPsa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOrigin {
    /// The change was made in this product.
    Local,
    ExternalVendor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketLinkRecord {
    pub incident_id: String,
    pub vendor: TicketVendor,
    pub external_ticket_id: String,
    pub provider_scoped: bool,
    pub org_company_map: BTreeMap<String, String>,
    pub local_state: String,
    pub external_state: String,
    pub last_synced_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoarGeneratedArtifacts {
    pub shuffle_app_json: Value,
    pub tracecat_template_yaml: String,
}

#[must_use]
pub fn evaluate_paging_route(
    alert: &NotificationAlert,
    channel: NotificationChannelKind,
    quiet: &QuietHoursPolicy,
    hour_utc: u8,
) -> PagingDecision {
    if matches!(
        channel,
        NotificationChannelKind::PagerDuty | NotificationChannelKind::Alertmanager
    ) && !matches!(
        alert.finding_class,
        FindingClass::Threat | FindingClass::Tamper
    ) {
        return PagingDecision::SuppressedNonPagingClass;
    }

    if quiet.enabled
        && is_in_quiet_window(hour_utc, quiet.start_hour_utc, quiet.end_hour_utc)
        && !(quiet.bypass_for_tamper && alert.finding_class == FindingClass::Tamper)
    {
        return PagingDecision::DeferredQuietHours;
    }

    PagingDecision::SendNow
}

#[must_use]
pub fn escape_inert_slack_text(raw: &str) -> String {
    let safe = sanitize_inert_text(raw, DEFAULT_INERT_MAX_CHARS);
    safe.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('`', "'")
        .replace('@', "@\u{200B}")
}

#[must_use]
pub fn escape_inert_teams_text(raw: &str) -> String {
    let safe = sanitize_inert_text(raw, DEFAULT_INERT_MAX_CHARS);
    safe.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

pub fn build_slack_or_mattermost_payload(
    alert: &NotificationAlert,
    buttons: &ChatButtonPolicy,
    brand_product_name: &str,
) -> Value {
    let safe_title = escape_inert_slack_text(&alert.title);
    let safe_summary = escape_inert_slack_text(&alert.untrusted_summary);
    let safe_brand = escape_inert_slack_text(brand_product_name);
    let safe_rule = escape_inert_slack_text(&alert.rule_id);
    let safe_url = safe_console_url(&alert.console_url).unwrap_or("[invalid url omitted]");
    let mut blocks = vec![
        json!({
            "type": "header",
            "text": { "type": "plain_text", "text": format!("{safe_brand}: {safe_title}"), "emoji": false }
        }),
        json!({
            "type": "section",
            "text": { "type": "plain_text", "text": format!("Rule `{safe_rule}` | Summary: ```{safe_summary}```"), "emoji": false }
        }),
        json!({
            "type": "context",
            "elements": [
                { "type": "plain_text", "text": format!("Console: {safe_url}") }
            ]
        }),
    ];

    if buttons.buttons_enabled && alert.rule_min_grade == ApprovalGrade::G0 {
        blocks.push(json!({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": { "type": "plain_text", "text": "Approve G0" },
                    "value": format!("approve:{}:{}", alert.alert_id, alert.author_principal_id),
                    "action_id": "grdr_g0_approve"
                }
            ]
        }));
    }

    json!({
        "text": format!("{safe_brand}: {safe_title}"),
        "mrkdwn": false,
        "blocks": blocks
    })
}

pub fn build_teams_card_payload(
    alert: &NotificationAlert,
    buttons: &ChatButtonPolicy,
    brand_product_name: &str,
) -> Value {
    let safe_title = escape_inert_teams_text(&alert.title);
    let safe_summary = escape_inert_teams_text(&alert.untrusted_summary);
    let safe_brand = escape_inert_teams_text(brand_product_name);
    let safe_rule = escape_inert_teams_text(&alert.rule_id);
    let mut actions = Vec::new();
    if let Some(valid_url) = safe_console_url(&alert.console_url) {
        actions.push(json!({
            "type": "Action.OpenUrl",
            "title": "Open Console",
            "url": valid_url
        }));
    }
    if buttons.buttons_enabled && alert.rule_min_grade == ApprovalGrade::G0 {
        actions.push(json!({
            "type": "Action.Submit",
            "title": "Approve G0",
            "data": { "alert_id": alert.alert_id, "author": alert.author_principal_id }
        }));
    }

    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    { "type": "TextBlock", "text": format!("{safe_brand}: {safe_title} ({safe_rule})"), "weight": "Bolder", "wrap": true },
                    { "type": "TextBlock", "text": safe_summary, "wrap": true, "fontType": "Monospace" }
                ],
                "actions": actions
            }
        }]
    })
}

#[must_use]
pub fn build_pagerduty_event_payload(
    alert: &NotificationAlert,
    routing_key: &str,
    brand_product_name: &str,
) -> Value {
    let safe_summary = sanitize_inert_text(&alert.untrusted_summary, DEFAULT_INERT_MAX_CHARS);
    json!({
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": alert.alert_id,
        "payload": {
            "summary": format!("{}: {}", brand_product_name, sanitize_inert_text(&alert.title, 120)),
            "source": brand_product_name,
            "severity": alert.severity_label,
            "timestamp": alert.created_at.to_string(),
            "custom_details": {
                "rule_id": alert.rule_id,
                "finding_class": format!("{:?}", alert.finding_class),
                "inert_excerpt": safe_summary,
                "console_url": safe_console_url(&alert.console_url).unwrap_or(""),
            }
        }
    })
}

#[must_use]
pub fn build_alertmanager_payload(alert: &NotificationAlert, brand_product_name: &str) -> Value {
    let safe_summary = sanitize_inert_text(&alert.untrusted_summary, DEFAULT_INERT_MAX_CHARS);
    json!([{
        "labels": {
            "alertname": sanitize_inert_text(&alert.rule_id, 64),
            "severity": alert.severity_label,
            "service": brand_product_name,
            "finding_class": format!("{:?}", alert.finding_class),
        },
        "annotations": {
            "summary": sanitize_inert_text(&alert.title, 120),
            "description": safe_summary,
        },
        "startsAt": alert.created_at.to_string(),
        "generatorURL": safe_console_url(&alert.console_url).unwrap_or(""),
    }])
}

/// Where one notification goes and when a quiet-hours deferral is checked again.
#[derive(Clone, Copy)]
pub struct NotificationRoute<'a> {
    pub channel: NotificationChannelKind,
    pub endpoint_url: &'a str,
    pub routing_key: Option<&'a str>,
    pub webhook_signing_keys: &'a [WebhookSigningKey<'a>],
    pub quiet_hours_recheck_secs: u64,
}

/// Routes and sends one notification. A quiet-hours hold is `Deferred`, a non-paging finding
/// class is a `DeadLetter`, and an HTTP answer is classified like every other delivery.
pub async fn dispatch_notification(
    route: NotificationRoute<'_>,
    alert: &NotificationAlert,
    buttons: &ChatButtonPolicy,
    quiet: &QuietHoursPolicy,
    brand_product_name: &str,
    policy: &EgressPolicy,
) -> Result<DeliveryOutcome, IntegrationError> {
    let NotificationRoute {
        channel,
        endpoint_url,
        routing_key,
        webhook_signing_keys,
        quiet_hours_recheck_secs,
    } = route;
    let now_secs = Timestamp::now().as_second();
    let secs_in_day = now_secs.rem_euclid(86_400);
    let hour_utc = u8::try_from(secs_in_day / 3_600).unwrap_or(0);
    match evaluate_paging_route(alert, channel, quiet, hour_utc) {
        PagingDecision::SendNow => {}
        PagingDecision::DeferredQuietHours => {
            return Ok(DeliveryOutcome::Deferred {
                retry_after_secs: quiet_hours_recheck_secs,
                reason: "notification deferred by quiet hours policy".to_owned(),
            });
        }
        PagingDecision::SuppressedNonPagingClass => {
            return Ok(DeliveryOutcome::DeadLetter {
                http_status: 422,
                reason: "non-paging finding class suppressed by policy".to_owned(),
            });
        }
    }
    let payload = match channel {
        NotificationChannelKind::Slack | NotificationChannelKind::Mattermost => {
            build_slack_or_mattermost_payload(alert, buttons, brand_product_name)
        }
        NotificationChannelKind::Teams => {
            build_teams_card_payload(alert, buttons, brand_product_name)
        }
        NotificationChannelKind::PagerDuty => {
            let key = routing_key
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| {
                    IntegrationError::InvalidManifest(
                        "PagerDuty dispatch requires a non-empty routing_key".to_owned(),
                    )
                })?;
            build_pagerduty_event_payload(alert, key, brand_product_name)
        }
        NotificationChannelKind::Alertmanager => {
            build_alertmanager_payload(alert, brand_product_name)
        }
        NotificationChannelKind::SignedWebhook => json!({
            "alert_id": alert.alert_id,
            "rule_id": alert.rule_id,
            "summary": sanitize_inert_text(&alert.untrusted_summary, DEFAULT_INERT_MAX_CHARS),
        }),
    };
    let body = serde_json::to_vec(&payload)
        .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
    let headers = if channel == NotificationChannelKind::SignedWebhook {
        sign_standard_webhook(&alert.alert_id, now_secs, &body, webhook_signing_keys)
            .map_err(|_| IntegrationError::WebhookSigning("valid signing keys are required"))?
            .into_http_headers()
    } else {
        BTreeMap::new()
    };
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: endpoint_url.to_owned(),
        content_type: "application/json".to_owned(),
        headers,
        body,
    };
    let bytes_sent = req.body.len();
    let resp = send(&req, policy).await?;
    Ok(DeliveryOutcome::from_http(&resp, bytes_sent))
}

fn is_in_quiet_window(hour: u8, start: u8, end: u8) -> bool {
    if start == end {
        return false;
    }
    if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}
